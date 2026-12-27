import hashlib
import json
import math
import subprocess
import sys
from collections import Counter, defaultdict
from statistics import mean, median, pstdev
from typing import Annotated
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.encoders import jsonable_encoder
from psycopg.types.json import Jsonb
from pydantic import Field

from backend.auth import audit, require_mutation, require_origin, require_user
from backend.clues import PLACE
from backend.db import connect
from backend.measurements import fraction, revisit_rate, timing
from backend.overview import explored
from lab_policy import Model

router=APIRouter(prefix="/api/v1")
ALGORITHM="behavior-3"  # 2: finer gap bins and transition counts. 3: paths outside the site by class.


class Sql(Model):
    query:str=Field(min_length=1,max_length=8000)
    session_ids:list[UUID]=Field(default_factory=list,max_length=100)


class Saved(Model):
    name:str=Field(min_length=1,max_length=80)
    query:str=Field(min_length=1,max_length=8000)


class Behavior(Model):
    session_ids:list[UUID]=Field(min_length=1,max_length=60)
    seed:int=Field(default=42,ge=0,le=2**32-1)
    min_cluster_size:int=Field(default=3,ge=2,le=20)
    embedding:bool=False


@router.get("/search",dependencies=[Depends(require_user)])
def search(term:Annotated[str,Query(max_length=8192)]="",session_id:UUID|None=None,
           status:Annotated[int|None,Query(ge=100,le=599)]=None,offset:Annotated[int,Query(ge=0,le=100000)]=0):
    with connect() as conn:
        return conn.execute(
            """SELECT t.request_id,t.session_id,COALESCE(t.details->>'uri',t.route) AS route,t.method,t.status,t.received_at,t.timed_ms
               FROM http_transactions t
               WHERE (%s::uuid IS NULL OR t.session_id=%s) AND (%s::int IS NULL OR t.status=%s)
                 AND (%s='' OR strpos(lower(concat_ws(' ',t.details->>'uri',t.route,t.method)),lower(%s))>0)
               ORDER BY t.received_at DESC,t.request_id LIMIT 100 OFFSET %s""",
            (session_id,session_id,status,status,term,term,offset),
        ).fetchall()


@router.get("/sql/saved")
def saved_queries(user:dict=Depends(require_user)):
    with connect() as conn:
        return conn.execute("SELECT id,name,query,created_at FROM saved_queries WHERE owner=%s ORDER BY created_at DESC LIMIT 100",
                            (user["username"],)).fetchall()


@router.post("/sql/saved",status_code=201)
def save_query(request:Request,payload:Saved):
    user=require_mutation(request,admin=True,research=True)
    identifier=uuid4()
    with connect() as conn:
        conn.execute("INSERT INTO saved_queries(id,owner,name,query) VALUES (%s,%s,%s,%s)",
                     (identifier,user["username"],payload.name,payload.query))
    return {"id":identifier}


@router.post("/sql")
def sql(request:Request,payload:Sql):
    require_origin(request)
    require_user(request)
    with connect() as conn:
        rows=conn.execute(
            """SELECT session_id,request_id,method,route,status,timed_ms,received_at,
                      details->'clues'->>'path_class' AS path_class,details->'clues'->>'path_ref' AS path_ref,
                      details->'clues'->>'query_ref' AS query_ref,
                      (SELECT string_agg(DISTINCT name,',' ORDER BY name) FROM jsonb_array_elements_text(
                          COALESCE(details->'clues'->'input_classes','[]')||COALESCE(details#>'{clues,body,input_classes}','[]')
                      ) AS name) AS input_classes,
                      details->'clues'->>'agent_family' AS agent_family,details->>'uri' AS uri,
                      (SELECT user_agent FROM raw_requests r WHERE r.request_id=t.request_id) AS user_agent
               FROM http_transactions t
               WHERE (%s OR session_id=ANY(%s::uuid[])) ORDER BY received_at DESC LIMIT 20001""",
            (not payload.session_ids,payload.session_ids),
        ).fetchall()
    subset=[list(record.values()) for record in rows[:20000]]
    try:
        result=subprocess.run(
            [sys.executable,"-m","backend.sql_worker"],
            input=json.dumps(jsonable_encoder({"query":payload.query,"rows":subset})),capture_output=True,encoding="utf-8",
            timeout=8,env={"PYTHONDONTWRITEBYTECODE":"1","PYTHONUNBUFFERED":"1"},
        )
    except subprocess.TimeoutExpired:
        raise HTTPException(408,"Query timed out") from None
    if result.returncode:
        raise HTTPException(422,"Only read-only SELECT over the traffic table is supported")
    return json.loads(result.stdout)|{"input_truncated":len(rows)>20000}


def distance(a,b,cost,mode):
    previous=list(range(len(b)+1)) if mode=="edit" else [0]+[math.inf]*len(b)
    for i,left in enumerate(a,1):
        values=[i if mode=="edit" else math.inf]
        for j,right in enumerate(b,1):
            candidates=(previous[j],values[-1],previous[j-1])
            values.append(min(candidates[0]+1,candidates[1]+1,candidates[2]+cost(left,right))
                          if mode=="edit" else min(candidates)+cost(left,right))
        previous=values
    return previous[-1] if a and b else (len(a)+len(b) if mode=="edit" else None)


def exact_path(row):
    return row["route"] if row["route"].startswith("/") else row["path_ref"] or row["place"]


def summarize(rows):
    routes=[row["place"] for row in rows]
    gaps=[(b["received_at"]-a["received_at"]).total_seconds() for a,b in zip(rows,rows[1:])]
    counts=Counter(routes)
    transitions=defaultdict(Counter)
    for a,b in zip(routes,routes[1:]):
        transitions[a][b]+=1
    occupancy=len(rows) or 1
    rhythm=timing(gaps)
    observed_until=max((row["completed_at"].timestamp() for row in rows),default=0)
    revisit=revisit_rate([
        {"route":exact_path(row),"series":row["connection_id"] or row["request_id"],
         "received":row["received_at"].timestamp(),"completed":row["completed_at"].timestamp()}
        for row in rows
    ],observed_until)
    observed_signatures={(row["method"],exact_path(row)) for row in rows}
    return {
        "count":len(rows),"routes":dict(counts),"entropy":-sum((n/occupancy)*math.log2(n/occupancy) for n in counts.values()),
        "transitions":{origin:{target:n/sum(edges.values()) for target,n in edges.items()} for origin,edges in transitions.items()},
        "transition_counts":{origin:dict(edges) for origin,edges in transitions.items()},
        "interval_median":median(gaps) if gaps else None,"interval_deviation":pstdev(gaps) if len(gaps)>1 else None,
        "sequence":routes[:250],"gaps":gaps[:250],
        "rhythm":rhythm,"observed_revisit":revisit,
        "explored":explored(rows),
        "method_route_repeat":fraction(len(rows)-len(observed_signatures),len(rows)),
    }


def analyze(data,config):
    summaries={key:summarize(rows) for key,rows in data.items()}
    comparisons=[]
    first=next(iter(summaries),None)
    if first is not None:
        for key,summary in summaries.items():
            if key==first:
                continue
            reference=summaries[first]
            a,b=set(reference["routes"]),set(summary["routes"])
            magnitude=max(len(reference["sequence"]),len(summary["sequence"]))
            comparisons.append({
                "left":first,"right":key,"route_jaccard":len(a&b)/len(a|b) if a|b else None,
                "sequence_distance":distance(reference["sequence"],summary["sequence"],lambda x,y:int(x!=y),"edit")/magnitude if magnitude else None,
                "timing_dtw":distance(reference["gaps"],summary["gaps"],lambda x,y:abs(x-y),"dtw"),
            })
    whole=Counter(route for rows in data.values() for route in {row["place"] for row in rows})
    anomalies=[{"session_id":key,"route":row["place"],"request_id":row["request_id"],"frequency":whole[row["place"]],
                "population":len(data),"kind":"rare_route"}
               for key,rows in data.items() for row in rows if whole[row["place"]]==1][:200] if len(data)>1 else []
    clusters=None
    if len(data)>=config.min_cluster_size:
        from sklearn.cluster import HDBSCAN
        from sklearn.preprocessing import StandardScaler
        points=[[math.log1p(stat["count"]),len(stat["routes"]),stat["entropy"],stat["interval_median"] or 0,
                 stat["interval_deviation"] or 0] for stat in summaries.values()]
        points=StandardScaler().fit_transform(points)
        labels=HDBSCAN(min_cluster_size=config.min_cluster_size).fit_predict(points).tolist()
        embedding=None
        if config.embedding and len(data)>=5:
            from umap import UMAP
            embedding=UMAP(n_components=2,n_neighbors=min(10,len(data)-1),random_state=config.seed,n_jobs=1).fit_transform(points).tolist()
        clusters=[{"session_id":key,"cluster":label,"position":embedding[index] if embedding else None}
                  for index,(key,label) in enumerate(zip(summaries,labels))]
    for summary in summaries.values():
        summary.pop("sequence")
        summary.pop("gaps")
    return {"algorithm":ALGORITHM,"summaries":summaries,"comparisons":comparisons,"anomalies":anomalies,"clusters":clusters}


@router.post("/analytics/behavior",status_code=201)
def behavior(request:Request,payload:Behavior):
    user=require_mutation(request,admin=True,research=True)
    identifier=uuid4()
    with connect() as conn:
        rows=conn.execute(
            f"""SELECT request_id,session_id,place,path_ref,route,status,method,received_at,completed_at,connection_id FROM (
               SELECT t.request_id,t.session_id,{PLACE} AS place,t.details->'clues'->>'path_ref' AS path_ref,t.route,t.status,t.method,t.received_at,t.completed_at,e.connection_id,
                      row_number() OVER(PARTITION BY t.session_id ORDER BY t.received_at,t.request_id) AS n
               FROM http_transactions t JOIN events e USING(event_id) WHERE t.session_id=ANY(%s::uuid[])) q
               WHERE n<=1000 ORDER BY session_id,n""",
            (payload.session_ids,),
        ).fetchall()
    grouped=defaultdict(list)
    for row in rows:
        grouped[str(row["session_id"])].append(row)
    result=analyze(grouped,payload)
    params=payload.model_dump(mode="json") | {"requests_per_session_limit":1000,"sequence_limit":250}
    key=hashlib.sha256(json.dumps(params,sort_keys=True).encode()).hexdigest()
    with connect() as conn:
        conn.execute("INSERT INTO analysis_runs(id,algorithm,parameters,result) VALUES (%s,%s,%s,%s)",
                     (identifier,ALGORITHM,Jsonb(params),Jsonb(jsonable_encoder(result))))
        audit(conn,user["username"],"analytics.behavior","ok",{"id":str(identifier),"parameters":key})
    return {"id":identifier,"parameter_hash":key,**result}


@router.get("/analytics/behavior/{identifier}",dependencies=[Depends(require_user)])
def saved_behavior(identifier:UUID):
    with connect() as conn:
        row=conn.execute("SELECT * FROM analysis_runs WHERE id=%s",(identifier,)).fetchone()
        if not row:
            raise HTTPException(404,"Analysis not found")
        return row
