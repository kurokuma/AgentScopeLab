import base64
import hashlib
import io
import json
import lzma
import re
import struct
import zipfile
import zlib
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, UploadFile
from psycopg.types.json import Jsonb

from backend.auth import audit, require_mutation, require_user
from backend.db import connect
from capture.config import MIB, write_json
from lab_signals import clean_clues

router=APIRouter(prefix="/api/v1")
IMPORTS=Path("/var/lib/lab-packet-imports")
LIMIT=64*MIB
UNPACKED=768*MIB  # The same bodies stand in the JSONL, HAR and Parquet files.
# Everything the standard ZIP and JSON readers raise for damaged, encrypted or unsupported input.
MALFORMED=(OSError,ValueError,KeyError,TypeError,AttributeError,OverflowError,EOFError,RuntimeError,
           struct.error,zipfile.BadZipFile,zlib.error,lzma.LZMAError)


def safe_zip(raw):
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        files=archive.infolist()
        if not files or len(files)>80 or sum(item.file_size for item in files)>UNPACKED:
            raise ValueError("Archive bounds")
        names={item.filename for item in files}
        if len(names)!=len(files) or any(
            item.flag_bits&1 or item.is_dir() or (item.external_attr>>16)&0o170000 == 0o120000
            or not re.fullmatch(r"[0-9a-f-]{36}/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*",item.filename)
            or any(part in {"..","."} for part in item.filename.split("/")) for item in files
        ):
            raise ValueError("Invalid archive name")
        root=str(UUID(files[0].filename.split("/")[0]))
        if not all(name.startswith(root+"/") for name in names):
            raise ValueError("Archive has multiple roots")
        checks=root+"/checksums.sha256"
        recorded={}
        for line in archive.read(checks).decode("utf-8").splitlines():
            digest,relative=line.split("  ",1)
            path=root+"/"+relative
            if not re.fullmatch(r"[a-f0-9]{64}",digest) or path in recorded:
                raise ValueError("Invalid checksum record")
            recorded[path]=digest
        if names-{checks}!=set(recorded):
            raise ValueError("Archive checksum coverage")
        for path,digest in recorded.items():
            if hashlib.sha256(archive.read(path)).hexdigest()!=digest:
                raise ValueError("Archive checksum mismatch")
        manifest=json.loads(archive.read(root+"/manifest.json"))
        if manifest["schema_version"]!=1:
            raise ValueError("Archive schema version")
        return [json.loads(line) for line in archive.read(root+"/http/transactions.jsonl").splitlines()]


def utc(value):
    result=datetime.fromisoformat(value)
    if result.tzinfo is None:
        raise ValueError("Missing timezone")
    return result.astimezone(UTC)


def text(value,limit=256*1024):
    """Accept a recorded value only as text that PostgreSQL can store."""
    if value is None:
        return None
    if not isinstance(value,str) or len(value)>limit:
        raise ValueError("Invalid text")
    return value.replace("\x00","")


def header_list(value):
    if value is None:
        return None
    if not isinstance(value,list) or len(value)>1000 or any(not isinstance(pair,list) or len(pair)!=2 for pair in value):
        raise ValueError("Invalid headers")
    return [[text(name),text(content)] for name,content in value]


def body_bytes(row,name):
    value=row.get(name)
    if value is None:
        return None
    if not isinstance(value,str):
        raise ValueError("Invalid body")
    return base64.b64decode(value,validate=True) if row.get(name+"_encoding")=="base64" else value.encode()


def rows_of_zip(raw):
    rows=safe_zip(raw)
    if len(rows)>20000:
        raise ValueError("Row limit")
    clean=[]
    for row in rows:
        start,end=utc(row["received_at"]),utc(row["completed_at"])
        integer=lambda variable: min(2**31-1,max(0,int(row.get(variable) or 0)))
        if end<start:
            raise ValueError("Invalid time")
        code=row["status"]
        details=row.get("details")
        clues=clean_clues(details.get("clues")) if isinstance(details,dict) else None
        recorded={name:value for name,value in (
            ("uri",text(row.get("uri"))),
            ("request_headers",header_list(details.get("request_headers")) if isinstance(details,dict) else None),
            ("response_headers",header_list(details.get("response_headers")) if isinstance(details,dict) else None),
        ) if value is not None}
        agent=next((value for name,value in recorded.get("request_headers",[]) if name and name.lower()=="user-agent"),None)
        clean.append({
            "raw":{"uri":recorded["uri"],"user_agent":agent,"content_type":text(row.get("content_type")),
                   "request_headers":Jsonb(recorded.get("request_headers")),"response_headers":Jsonb(recorded.get("response_headers")),
                   "request_body":body_bytes(row,"request_body"),"response_body":body_bytes(row,"response_body")} if "uri" in recorded else None,
            "received_at":start,"completed_at":end,
            "route":text(row["route"]) or "/",
            "method":text(row["method"],200) or "OTHER",
            "protocol":text(row["protocol"],200) or "OTHER",
            "status":code if type(code) is int and 100<=code<=599 else None,
            "timed_ms":integer("timed_ms"),"request_wire_bytes":integer("request_wire_bytes"),
            "response_body_bytes":integer("response_body_bytes"),
            "details":{"availability":"missing"}|({"clues":clues} if clues else {})|recorded,
        })
    return sorted(clean,key=lambda item:item["received_at"])


def rows_of_log(raw,kind):
    lines=raw.splitlines()
    if len(lines)>20000:
        raise ValueError("Too many rows")
    clean=[]
    for line in lines:
        if not line:
            continue
        row=json.loads(line)
        if not isinstance(row,dict):
            raise ValueError("Expected NDJSON objects")
        try:
            when=datetime.fromtimestamp(float(row.get("ts")),UTC) if kind=="zeek" else utc(row.get("timestamp"))
        except (OSError,ValueError,TypeError,OverflowError):
            when=None
        protocol=str(row.get("proto","")).upper()
        alert=row.get("alert")
        action=alert.get("action") if isinstance(alert,dict) else None
        label=row.get("event_type") if kind=="suricata" else "connection"
        clean.append((
            when,label if label in ("alert","flow","http","tls","dns","connection") else "unknown",
            protocol if protocol in {"TCP","UDP","ICMP"} else None,action if action in ("allowed","blocked") else None,
        ))
    return clean


# Synchronous on purpose: FastAPI runs it in a worker thread, so a large import does not stall the API.
@router.post("/imports/{kind}",status_code=201)
def import_capture(request:Request,kind:Literal["zip","pcap","zeek","suricata"],file:UploadFile,session_id:UUID|None=None):
    user=require_mutation(request,admin=True)
    raw=file.file.read(LIMIT+1)
    if not 0<len(raw)<=LIMIT:
        raise HTTPException(413,"Upload size limit")
    identifier=uuid4()
    try:
        if kind=="zip":
            rows=rows_of_zip(raw)
            quality={"imported":True,"saved":len(rows),"pending":0,"packet_quality":"unavailable",
                     "packet_capture":{"state":"unavailable","reason":"original_packets_not_in_zip"}}
            begin=rows[0]["received_at"] if rows else None
            ended=max(row["completed_at"] for row in rows) if rows else None
        elif kind=="pcap":
            if raw[:4] not in (b"\x0a\x0d\x0d\x0a",b"\xd4\xc3\xb2\xa1",b"\xa1\xb2\xc3\xd4",b"\x4d\x3c\xb2\xa1",b"\xa1\xb2\x3c\x4d"):
                raise ValueError("Expected PCAP or PCAPNG")
            rows=[]
            quality={"imported":True,"saved":0,"pending":0,"http_quality":"unavailable",
                     "packet_capture":{"state":"pending","observation_point":"external_import"}}
            begin=ended=None
        else:
            if session_id is None:
                raise ValueError("An existing session is required")
            rows=rows_of_log(raw,kind)
    except MALFORMED:
        raise HTTPException(422,"Invalid or modified archive") from None
    with connect() as conn:
        if kind in {"zeek","suricata"}:
            if not conn.execute("SELECT 1 FROM sessions WHERE id=%s",(session_id,)).fetchone():
                raise HTTPException(404,"Session not found")
            with conn.cursor() as cursor:
                cursor.executemany("INSERT INTO imported_logs VALUES (%s,%s,%s,%s,%s,%s,%s,NULL)",
                                   [(uuid4(),session_id,kind,*row) for row in rows])
            audit(conn,user["username"],"import."+kind,"ok",{"session_id":str(session_id),"rows":len(rows)})
            return {"session_id":session_id,"records":len(rows),"correlation":"unmatched"}
        config={"template_id":"catalog","capture":{"enabled":False},"imported":kind}
        if kind=="pcap":
            config["capture"]={"enabled":True,"external_capture":True}
        conn.execute(
            "INSERT INTO sessions(id,state,seed,configuration,quality,started_at,ended_at,next_seq) VALUES (%s,'SEALED',0,%s,%s,%s,%s,%s)",
            (identifier,Jsonb(config),Jsonb(quality),begin,ended,len(rows)+1),
        )
        if kind=="pcap":
            directory=IMPORTS/str(identifier)
            directory.mkdir(mode=0o750)
            (directory/"source.pcap").write_bytes(raw)
            write_json(directory/"request.json",{"state":"queued","bytes":len(raw)})
        records=[row|{"seq":seq,"request_id":uuid4().hex,"event_id":uuid4(),"session_id":identifier,
                      "data":Jsonb({key:row[key] for key in ("method","route","status","timed_ms","details")}),"details":Jsonb(row["details"])}
                 for seq,row in enumerate(rows,1)]
        with conn.cursor() as cursor:
            cursor.executemany(
                """INSERT INTO admission_receipts(request_id,session_id,received_at)
                   VALUES (%(request_id)s,%(session_id)s,%(received_at)s)""",records,
            )
            cursor.executemany(
                """INSERT INTO events(event_id,schema_version,session_id,seq,observed_at,source,kind,request_id,config_rev,evidence,data)
                   VALUES(%(event_id)s,1,%(session_id)s,%(seq)s,%(completed_at)s,'import','http.completed',
                          %(request_id)s,1,'observed',%(data)s)""",records,
            )
            cursor.executemany(
                """INSERT INTO http_transactions(request_id,event_id,session_id,received_at,completed_at,method,route,protocol,
                          status,timed_ms,request_wire_bytes,response_body_bytes,details)
                   VALUES (%(request_id)s,%(event_id)s,%(session_id)s,%(received_at)s,%(completed_at)s,%(method)s,%(route)s,
                           %(protocol)s,%(status)s,%(timed_ms)s,%(request_wire_bytes)s,%(response_body_bytes)s,%(details)s)""",records,
            )
            cursor.executemany(
                """INSERT INTO raw_requests(request_id,session_id,uri,user_agent,content_type,request_headers,response_headers,
                                            request_body,response_body)
                   VALUES (%(request_id)s,%(session_id)s,%(uri)s,%(user_agent)s,%(content_type)s,%(request_headers)s,
                           %(response_headers)s,%(request_body)s,%(response_body)s)""",
                [row["raw"]|{"request_id":row["request_id"],"session_id":identifier} for row in records if row.get("raw")],
            )
        audit(conn,user["username"],"import."+kind,"ok",{"session_id":str(identifier),"rows":len(rows)})
    return {"session_id":identifier,"records":len(rows),"format":kind}


@router.get("/imports/{session_id}/logs",dependencies=[Depends(require_user)])
def imported_logs(session_id:UUID):
    with connect() as conn:
        return conn.execute(
            """SELECT source,kind,observed_at,protocol,action,matched_request FROM imported_logs
               WHERE session_id=%s ORDER BY observed_at LIMIT 1000""",(session_id,),
        ).fetchall()
