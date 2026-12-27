import html
import hashlib
import io
import json
import os
from typing import Literal
from urllib.error import URLError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request as LocalRequest, build_opener
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.responses import Response
from psycopg.types.json import Jsonb
from pydantic import Field

from backend.auth import audit, require_mutation, require_user
from backend.db import connect
from backend.packets import datetime_us
from backend.research import experiment
from lab_policy import Model

router=APIRouter(prefix="/api/v1")


class Presentation(Model):
    expected_rev:int=Field(ge=1)
    session_id:UUID|None=None
    cursor:int=Field(default=0,ge=0)
    paused:bool=True
    language:Literal["ja","en"]="ja"
    theme:Literal["dark","light"]="dark"
    text_scale:int=Field(default=100,ge=80,le=200)
    stop_kind:str|None=Field(default=None,pattern=r"^[a-z0-9_.]{1,80}$")


@router.get("/present",dependencies=[Depends(require_user)])
def state():
    with connect() as conn:
        state=conn.execute("SELECT revision,session_id,cursor,paused,language,theme,text_scale,stop_kind FROM presentation").fetchone()
        state["events"]=[]
        if state["session_id"]:
            state["events"]=conn.execute(
                """SELECT seq,kind,source,observed_at,request_id,
                          jsonb_strip_nulls(jsonb_build_object('route',COALESCE(data#>'{details,uri}',data->'route'),'method',data->'method',
                            'status',data->'status','decision',data->'decision','action',data->'action')) AS data
                   FROM events WHERE session_id=%s AND seq<=%s ORDER BY seq DESC LIMIT 20""",
                (state["session_id"],state["cursor"]),
            ).fetchall()
        return state


@router.put("/present")
def set_state(request:Request,payload:Presentation):
    user=require_mutation(request,admin=True)
    with connect() as conn:
        current=conn.execute("SELECT * FROM presentation FOR UPDATE").fetchone()
        if current["revision"]!=payload.expected_rev:
            raise HTTPException(409,"Presentation changed")
        cursor=payload.cursor
        paused=payload.paused
        if payload.session_id:
            experiment(conn,payload.session_id,closed=True)
            maximum=conn.execute("SELECT COALESCE(max(seq),0) AS last FROM events WHERE session_id=%s",
                                 (payload.session_id,)).fetchone()["last"]
            cursor=min(cursor,maximum)
            if payload.stop_kind and cursor>current["cursor"] and payload.session_id==current["session_id"]:
                stop=conn.execute(
                    "SELECT min(seq) AS stop FROM events WHERE session_id=%s AND kind=%s AND seq>%s AND seq<=%s",
                    (payload.session_id,payload.stop_kind,current["cursor"],cursor),
                ).fetchone()["stop"]
                if stop is not None:
                    cursor,paused=stop,True
        conn.execute(
            """UPDATE presentation SET revision=revision+1,session_id=%s,cursor=%s,paused=%s,
                      language=%s,theme=%s,text_scale=%s,stop_kind=%s""",
            (payload.session_id,cursor,paused,payload.language,payload.theme,payload.text_scale,payload.stop_kind),
        )
        audit(conn,user["username"],"present.update","ok",{"revision":current["revision"]+1})
    return state()


def pdf_bytes(session_id,lines):
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen.canvas import Canvas
    result=io.BytesIO()
    output=Canvas(result,pagesize=A4)
    output.setTitle("AgentScope Lab · report")
    output.setFont("Helvetica-Bold",18)
    output.drawString(42,790,"AgentScope Lab | Experiment Report")
    output.setFont("Helvetica",10)
    output.drawString(42,766,str(session_id))
    y=730
    for line in lines:
        output.drawString(42,y,line[:100])
        y-=17
        if y<55:
            output.showPage()
            output.setFont("Helvetica",10)
            y=790
    output.save()
    return result.getvalue()


def json_lines(rows):
    return "".join(json.dumps(jsonable_encoder(item),ensure_ascii=False,separators=(",",":"))+"\n" for item in rows).encode()


@router.get("/reports/{session_id}", dependencies=[Depends(require_user)])
def report(session_id:UUID,format:Literal["html","pdf","svg","png","notebook","athena","zeek","opensearch","otlp"]="html"):
    with connect() as conn:
        session=experiment(conn,session_id,closed=True)
        rows=conn.execute(
            """SELECT request_id,method,route,COALESCE(details->>'uri',route) AS uri,status,timed_ms,received_at FROM http_transactions
               WHERE session_id=%s ORDER BY received_at LIMIT 20000""",(session_id,),
        ).fetchall()
        counts=conn.execute("SELECT source,count(*) AS n FROM events WHERE session_id=%s GROUP BY source ORDER BY source",
                            (session_id,)).fetchall()
        trace_events=conn.execute(
            "SELECT event_id,source,kind,observed_at FROM events WHERE session_id=%s ORDER BY seq LIMIT 20000",
            (session_id,),
        ).fetchall() if format=="otlp" else []
    q=session["quality"]
    metrics=[("Recorded requests",q.get("saved",len(rows))),("Pending requests",q.get("pending")),
             ("WAF blocks",q.get("waf_blocks")),("Packet quality",q.get("packet_quality"))]
    suffix=format
    if format=="pdf":
        body=pdf_bytes(session_id,[f"{label}: {value if value is not None else 'N/A'}" for label,value in metrics]
                       +[f"{entry['source']}: {entry['n']} events" for entry in counts])
        media="application/pdf"
    elif format in {"svg","png"}:
        # An unmeasured value has no bar and is labelled N/A, unlike a measured zero.
        values=[value for _,value in metrics[:3]]
        cap=max((value for value in values if value is not None),default=0) or 1
        if format=="png":
            from PIL import Image, ImageDraw
            display=Image.new("RGB",(800,320),"#f4f7f9")
            painter=ImageDraw.Draw(display)
            for index,(label,value) in enumerate(zip([key for key,_ in metrics],values)):
                y=70+65*index
                painter.text((18,y),label,fill="#18212e")
                width=int((value or 0)/cap*570)
                if value is not None:
                    painter.rectangle((180,y,180+width,y+20),fill="#247663")
                painter.text((188+width,y),"N/A" if value is None else str(value),fill="#18212e")
            output=io.BytesIO()
            display.save(output,format="PNG")
            body,media=output.getvalue(),"image/png"
        else:
            content="".join(
                f'<text x="16" y="{64+index*60}">{label}</text><rect x="175" y="{46+index*60}" width="{(value or 0)/cap*480}" height="24"/><text x="680" y="{64+index*60}">{"N/A" if value is None else value}</text>'
                for index,((label,_),value) in enumerate(zip(metrics,values))
            )
            body,media=f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 750 265"><g fill="#224f45" font-family="sans-serif">{content}</g></svg>'.encode(),"image/svg+xml"
    elif format=="notebook":
        source=["import pandas as pd","traffic = pd.read_parquet('http/traffic.parquet')",
                "traffic.groupby(['method', 'status'], dropna=False).size().sort_values(ascending=False)"]
        body=json.dumps({"nbformat":4,"nbformat_minor":5,"metadata":{"kernelspec":{"name":"python3","display_name":"Python 3","language":"python"}},
                         "cells":[{"cell_type":"code","id":"traffic-summary","metadata":{},"source":"\n".join(source),
                                   "execution_count":None,"outputs":[]}]}).encode()
        suffix,media="ipynb","application/json"
    elif format=="athena":
        suffix,media="sql","text/plain"
        body=b"""-- Upload http/traffic.parquet to an authorized bucket first.
CREATE EXTERNAL TABLE IF NOT EXISTS lab_traffic (
 request_id string, event_id string, received_at timestamp, completed_at timestamp,
 method string, route string, protocol string, status smallint, upstream_status smallint,
 timed_ms bigint, request_wire_bytes bigint, response_body_bytes bigint,
 frame_confidence string, frame_reason string, packet_stream bigint,
 frame_refs_json string, details_json string, uri string, content_type string,
 request_body string, request_body_encoding string, response_body string, response_body_encoding string
)
STORED AS PARQUET
LOCATION 's3://replace-with-authorized-bucket/lab/http/';
"""
    elif format=="zeek":
        suffix,media="jsonl","application/x-ndjson"
        body=json_lines([{"ts":row["received_at"].timestamp(),"uid":row["request_id"],"method":row["method"],
                          "uri":row["uri"],"status_code":row["status"],"duration":row["timed_ms"]/1000} for row in rows])
    elif format=="opensearch":
        suffix,media="ndjson","application/x-ndjson"
        bulk=[]
        for row in rows:
            bulk.extend(({"index":{"_index":"agentscope-traffic","_id":row["request_id"]}},row))
        body=json_lines(bulk)
    elif format=="otlp":
        suffix,media="json","application/json"
        trace=str(session_id).replace("-","")
        spans=[]
        for entry in trace_events:
            start=datetime_us(entry["observed_at"])*1000
            spans.append({
                "traceId":trace,"spanId":hashlib.sha256(str(entry["event_id"]).encode()).hexdigest()[:16],
                "name":entry["kind"],"kind":1,"startTimeUnixNano":str(start),"endTimeUnixNano":str(start),
                "attributes":[{"key":"lab.evidence_id","value":{"stringValue":str(entry["event_id"])}},
                              {"key":"lab.event_source","value":{"stringValue":entry["source"]}}],
            })
        body=json.dumps({"resourceSpans":[{"resource":{"attributes":[
            {"key":"service.name","value":{"stringValue":"agentscope-lab-observation"}},
        ]},"scopeSpans":[{"scope":{"name":"agentscope.local.export"},"spans":spans}]}]}).encode()
    else:
        table="".join(f"<tr><th>{html.escape(key)}</th><td>{html.escape(str(value)) if value is not None else 'N/A'}</td></tr>"
                      for key,value in metrics)
        body=(f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>AgentScope Lab</title></head>'
              f'<body><h1>Experiment report</h1><p>{session_id}</p><table>{table}</table></body></html>').encode()
        media="text/html"
    return Response(body,media_type=media,headers={"Content-Disposition":f'attachment; filename="{session_id}.{suffix}"'})


class Summary(Model):
    session_id:UUID


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None


@router.get("/extensions",dependencies=[Depends(require_user)])
def extensions():
    return {"local_summary":os.getenv("LAB_LLM_ENABLED")=="1","control":"local_collection_only"}


@router.post("/extensions/summary")
def summary(request:Request,payload:Summary):
    user=require_mutation(request,admin=True)
    if os.getenv("LAB_LLM_ENABLED")!="1":
        raise HTTPException(409,"Local summary extension is disabled")
    with connect() as conn:
        experiment(conn,payload.session_id,closed=True)
        rows=conn.execute(
            """SELECT event_id,source,kind,evidence FROM events WHERE session_id=%s ORDER BY seq LIMIT 150""",
            (payload.session_id,),
        ).fetchall()
    if not rows:
        raise HTTPException(422,"No evidence for this run")
    evidence=jsonable_encoder(rows)
    specification={
        "model":os.getenv("LAB_LLM_MODEL","qwen3:4b"),"stream":False,"format":"json",
        "messages":[{"role":"system","content":"Summarize the observation counts and event types in Japanese as JSON keys summary and evidence_ids. Use only provided event IDs."},
                    {"role":"user","content":json.dumps(evidence)}],
    }
    host=os.getenv("LAB_LLM_HOST","host.docker.internal")
    if host not in {"host.docker.internal","127.0.0.1"}:
        raise HTTPException(503,"Invalid local model host")
    try:
        opener=build_opener(ProxyHandler({}),NoRedirect())
        with opener.open(LocalRequest(f"http://{host}:11434/api/chat",data=json.dumps(specification).encode(),
                                      headers={"Content-Type":"application/json"}),timeout=25) as response:
            result=json.loads(json.loads(response.read(256*1024))["message"]["content"])
        identities=result["evidence_ids"]
        if not isinstance(identities,list) or not identities or not set(identities)<= {row["event_id"] for row in evidence}:
            raise ValueError("Missing evidence")
        result={"summary":str(result["summary"])[:4000],"evidence_ids":identities}
    except (OSError,URLError,ValueError,KeyError,TypeError):
        raise HTTPException(502,"Local model response unavailable or ungrounded") from None
    with connect() as conn:
        audit(conn,user["username"],"extensions.summary","ok",{"session_id":str(payload.session_id)})
    return result


@router.get("/settings/audit")
def audit_rows(user:dict=Depends(require_user)):
    if user["role"]!="admin":
        raise HTTPException(403,"Administrator required")
    with connect() as conn:
        return conn.execute("SELECT id,observed_at,actor,action,outcome FROM audit_log ORDER BY id DESC LIMIT 200").fetchall()


@router.post("/exports/batch",status_code=202)
def batch(request:Request, sessions:list[UUID]):
    user=require_mutation(request,admin=True)
    ids=list(dict.fromkeys(sessions))
    if not 1<=len(ids)<=30:
        raise HTTPException(422,"Select 1 to 30 sessions")
    with connect() as conn:
        jobs=[]
        for session in ids:
            experiment(conn,session,closed=True)
            job=uuid4()
            conn.execute("INSERT INTO jobs(id,kind,session_id,input) VALUES (%s,'export',%s,%s)",(job,session,Jsonb({"format":"zip"})))
            jobs.append(job)
        audit(conn,user["username"],"exports.batch","ok",{"count":len(jobs)})
        return {"jobs":jobs}
