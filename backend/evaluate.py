import math
import random
from collections import Counter, defaultdict
from datetime import timedelta
from statistics import mean, median, pstdev
from uuid import UUID, uuid4

import numpy as np
from fastapi import APIRouter, Depends, HTTPException, Request
from psycopg.types.json import Jsonb
from pydantic import Field
from typing import Literal

from backend.auth import audit, require_mutation, require_user
from backend.db import connect
from backend.measurements import split_groups
from backend.packets import datetime_us, open_index
from lab_policy import IMAGE_PATHS, TARGET_PATHS, Model

router = APIRouter(prefix="/api/v1")
MODEL_VERSION = "lab-baselines-3"  # 3: input clues, conditions without the user agent, shuffled-label control
SCOPES = ("A", "B", "C", "D")
WINDOWS = (10, 30, 60, 0)
AGENTS = ("with", "without")
REQUEST_LIMIT = 30000
SHUFFLES = 20
SUSPICIOUS_AUC = .65
HTTP_FEATURES = ("log_request_count","route_diversity","available_signature_repeat","post_fraction")
CLUE_FEATURES = ("unknown_path_fraction","probe_path_fraction","site_metadata_fraction","path_ref_diversity","exact_repeat_fraction",
                 "query_fraction","encoded_fraction","attack_input_fraction","attack_input_kinds")
AGENT_FEATURES = ("ua_presence",)
AGENT_CLUE_FEATURES = ("ua_ai_declared","ua_scanner","ua_script","ua_browser","ua_kinds")
TIMING_FEATURES = ("median_gap","gap_spread")
RESPONSE_FEATURES = (*TIMING_FEATURES,"completed_fraction","error_fraction")
PACKET_FEATURES = ("log_frame_count","streams_per_frame","mean_frame_size","retransmission_fraction","tls_frame_fraction")
INTERNAL_FEATURES = ("waf_per_request","application_per_request","database_per_request","honeypot_per_request")
PROBE_PATHS = {"secret_file","backup","cms","admin_panel","diagnostic","api_document","server_script","traversal"}
SCRIPT_AGENTS = {"curl","wget","powershell","python_requests","python_httpx","python_aiohttp","python_urllib","go_http",
                 "java_http","node_http","api_client"}
BROWSER_AGENTS = {"edge","firefox","chrome","safari"}


class Evaluation(Model):
    session_ids: list[UUID] = Field(min_length=1, max_length=200)
    scopes: list[Literal["A","B","C","D"]] = Field(default_factory=lambda:list(SCOPES), min_length=1, max_length=4)
    windows: list[Literal[0,10,30,60]] = Field(default_factory=lambda:list(WINDOWS),min_length=1,max_length=4)
    agent_conditions: list[Literal["with","without"]] = Field(default_factory=lambda:list(AGENTS),min_length=1,max_length=2)
    seed: int = Field(default=74, ge=0, le=2**53-1)
    holdout_tool: str | None = Field(default=None,max_length=80)
    r1_model: Literal["majority","ua_shape","timing","logistic","trees"] = "logistic"


@router.post("/evaluations", status_code=202)
def schedule(request:Request,payload:Evaluation):
    user=require_mutation(request,admin=True,research=True)
    ids=list(dict.fromkeys(payload.session_ids))
    identifier=uuid4()
    with connect() as conn:
        rows=conn.execute("SELECT id,state FROM sessions WHERE id=ANY(%s::uuid[])",(ids,)).fetchall()
        if len(rows)!=len(ids):
            raise HTTPException(404,"Unknown evaluation session")
        if any(row["state"] not in {"SEALED","INCOMPLETE"} for row in rows):
            raise HTTPException(409,"Use closed sessions")
        conn.execute("INSERT INTO jobs(id,kind,session_id,input) VALUES (%s,'evaluation',%s,%s)",
                     (identifier,ids[0],Jsonb(payload.model_dump(mode="json"))))
        audit(conn,user["username"],"evaluation.request","ok",{"run":str(identifier),"sessions":len(ids)})
    return {"job_id":identifier}


@router.get("/evaluations", dependencies=[Depends(require_user)])
def evaluations():
    with connect() as conn:
        return conn.execute(
            """SELECT j.id,j.state,j.error,j.created_at,e.revealed_at FROM jobs j LEFT JOIN evaluation_runs e USING(id)
               WHERE j.kind='evaluation' ORDER BY j.created_at DESC LIMIT 100"""
        ).fetchall()


@router.get("/evaluations/{evaluation_id}", dependencies=[Depends(require_user)])
def get_evaluation(evaluation_id:UUID):
    with connect() as conn:
        result=conn.execute(
            """SELECT id,created_at,specification,split,predictions,exclusion,validation,revealed_at,report
               FROM evaluation_runs WHERE id=%s""",(evaluation_id,),
        ).fetchone()
        if not result:
            raise HTTPException(404,"Evaluation not yet available")
        if result["revealed_at"] is None:
            result["exclusion"]=masked_exclusion(result["exclusion"])
        return result


def masked_exclusion(exclusion):
    """Some reasons derive from the truth labels, so every reason stays sealed until the reveal."""
    return {key:dict.fromkeys(sessions,"withheld_until_reveal") for key,sessions in exclusion.items()}


def ratio(numerator,denominator):
    return numerator/denominator if denominator else None


def metrics(predictions,truth):
    rows=[(value,truth.get(value["session"])) for value in predictions]
    rows=[(value,label) for value,label in rows if label and label["category"] in {"ai","human","scanner","browser","normal"}]
    tp=fp=tn=fn=0
    true_total=sum(label["category"]=="ai" for _,label in rows)
    guessed=Counter()
    matrix=defaultdict(Counter)
    false_accept=unknown=0
    for prediction,label in rows:
        truth_ai=label["category"]=="ai"
        guess=prediction["r1"]
        if guess:
            guessed["r1"]+=1
            if guess=="ai":
                tp+=int(truth_ai)
                fp+=int(not truth_ai)
            else:
                fn+=int(truth_ai)
                tn+=int(not truth_ai)
        if truth_ai and label["tool"]:
            expected="unknown" if label.get("held_out") else label["tool"]
            actual=prediction["r2"] or "abstain"
            matrix[expected][actual]+=1
            guessed["r2"]+=int(actual!="abstain")
            if expected=="unknown":
                unknown+=1
                false_accept+=int(actual not in {"unknown","abstain"})
    scores=sorted(((p["score"], l["category"]=="ai") for p,l in rows if p["score"] is not None),reverse=True)
    pos=sum(label for _,label in scores)
    ap=None
    if pos and pos!=len(scores):
        seen=0
        ap=0
        for end in range(len(scores)):
            seen+=int(scores[end][1])
            if end+1==len(scores) or scores[end+1][0]!=scores[end][0]:
                start=end
                while start and scores[start-1][0]==scores[end][0]:
                    start-=1
                ap+=(seen/(end+1))*sum(label for _,label in scores[start:end+1])/pos
    per_tool={}
    for tool, values in matrix.items():
        true_positive=values.get(tool,0)
        denom=sum(values.values())
        picks=sum(row.get(tool,0) for row in matrix.values())
        per_tool[tool]={
            "recall":ratio(true_positive,denom),"n":denom,
            "f1":ratio(2*true_positive,denom+picks),
            "recall_decided":ratio(true_positive,denom-values.get("abstain",0)),
        }
    n=len(rows)
    r2_total=sum(sum(row.values()) for row in matrix.values())
    return {
        "n":n,"r1_n_decided":guessed["r1"],"r1_coverage":ratio(guessed["r1"],n),
        "r1_abstention":ratio(n-guessed["r1"],n),"precision":ratio(tp,tp+fp),"recall_all":ratio(tp,true_total),
        "recall_decided":ratio(tp,tp+fn),"f1_decided":ratio(2*tp,2*tp+fp+fn),
        "f1_all":ratio(2*tp,true_total+tp+fp),"false_positive_rate":ratio(fp,n-true_total),"pr_auc":ap,
        "r2_n":r2_total,"r2_coverage":ratio(guessed["r2"],r2_total),"r2_abstention":ratio(r2_total-guessed["r2"],r2_total),
        "confusion":dict(matrix),"tool_metrics":per_tool,
        "macro_f1":mean([item["f1"] for item in per_tool.values()]) if per_tool else None,
        "unknown_false_accept":ratio(false_accept,unknown),"unknown_n":unknown,
    }


def intervals(predictions,truth,seed):
    groups=defaultdict(list)
    for value in predictions:
        groups[value["group"]].append(value)
    if len(groups)<5:
        return None
    rng=random.Random(seed)
    pools=list(groups.values())
    estimates=[]
    for _ in range(200):
        chosen=[item for _ in pools for item in rng.choice(pools)]
        estimate=metrics(chosen,truth)["recall_all"]
        if estimate is not None:
            estimates.append(estimate)
    if len(estimates)<100:
        return None
    estimates.sort()
    return {"recall_all":[estimates[int(len(estimates)*.025)],estimates[int(len(estimates)*.975)-1]],"groups":len(groups)}


@router.post("/evaluations/{evaluation_id}/reveal")
def reveal(request:Request,evaluation_id:UUID):
    user=require_mutation(request,admin=True,research=True)
    with connect() as conn:
        row=conn.execute("SELECT * FROM evaluation_runs WHERE id=%s FOR UPDATE",(evaluation_id,)).fetchone()
        if row is None:
            raise HTTPException(404,"Frozen evaluation not found")
        if row["report"] is not None:
            return row["report"]
        truth=row["frozen_truth"]
        results={}
        predictions=row["predictions"]
        for key,predicted in predictions.items():
            result=metrics(predicted,truth)
            result["interval95"]=intervals(predicted,truth,row["specification"]["seed"])
            results[key]=result
        result={"metrics":results,"truth":truth,"control":row["control"] or {},
                "errors":{key:judged_errors(items,truth) for key,items in predictions.items()},
                "first_decisions":first_decisions(predictions,truth) if row["control"] else {},
                "accuracy_status":"measured" if any(out["n"] for out in results.values()) else "not_evaluated"}
        conn.execute("UPDATE evaluation_runs SET revealed_at=clock_timestamp(),report=%s WHERE id=%s",(Jsonb(result),evaluation_id))
        audit(conn,user["username"],"evaluation.reveal","ok",{"run":str(evaluation_id)})
        return result


def error_kind(prediction,label):
    """Name what deserves a look at the original records, or None for a correct decision."""
    truth_ai=label["category"]=="ai"
    if prediction["r1"] is None:
        return "abstained"
    if (prediction["r1"]=="ai")!=truth_ai:
        return "false_negative" if truth_ai else "false_positive"
    if truth_ai and label["tool"] and prediction["r2"]:
        if label.get("held_out"):
            return None if prediction["r2"]=="unknown" else "unknown_accepted"
        if prediction["r2"]!=label["tool"]:
            return "wrong_tool"
    return None


def judged_errors(predictions,truth):
    found=[]
    for prediction in predictions:
        label=truth.get(prediction["session"])
        kind=error_kind(prediction,label) if label else None
        if kind:
            found.append({key:prediction.get(key) for key in ("session","reference","r1","r2","score","salient")}
                         |{"kind":kind,"category":label["category"],"tool":label["tool"]})
    return found


def first_decisions(predictions,truth):
    """Per scope and agent condition: when each run first got an R1 decision. Runs never decided are censored."""
    series=defaultdict(lambda:defaultdict(list))
    for key,items in predictions.items():
        scope,window,*rest=key.split(":")
        order=math.inf if window=="full" else int(window)
        for item in items:
            series[":".join((scope,*rest))][item["session"]].append((order,item))
    result={}
    for name,runs in series.items():
        times=[]
        right=0
        for identity,items in runs.items():
            first=next((item for _,item in sorted(items,key=lambda pair:pair[0]) if item["r1"]),None)
            if first:
                times.append(first["seconds"])
                right+=int((first["r1"]=="ai")==(truth[identity]["category"]=="ai"))
        result[name]={"runs":len(runs),"decided":len(times),"never_decided":len(runs)-len(times),
                      "median_seconds":median(times) if times else None,"correct":right,"accuracy":ratio(right,len(times))}
    return result


def rank_auc(scores,labels):
    """Chance that a random AI run scores above a random other run. None when one of the classes is absent."""
    positive=[score for score,label in zip(scores,labels) if label]
    negative=[score for score,label in zip(scores,labels) if not label]
    if not positive or not negative:
        return None
    return sum((a>b)+.5*(a==b) for a in positive for b in negative)/(len(positive)*len(negative))


def observe(conn,row,scopes,windows):
    """Return {(scope, window): (named features, observed seconds) or an exclusion reason} for one session."""
    pairs=[(scope,window) for scope in scopes for window in windows]
    end=row["ended_at"] or row["started_at"]
    if end is None or row["started_at"] is None:
        return dict.fromkeys(pairs,"no_observation")
    http=conn.execute(
        """SELECT received_at,completed_at,method,CASE WHEN route=ANY(%s) THEN route ELSE '[other]' END AS route,status,details->'clues' AS clues,details->'query_present' AS query_present,
                  jsonb_path_exists(details,'$.request_headers[*] ? (@[0] like_regex "^user-agent$" flag "i")') AS agent_header
           FROM http_transactions WHERE session_id=%s AND received_at<=%s ORDER BY received_at LIMIT %s""",
        (list(TARGET_PATHS | IMAGE_PATHS),row["id"],end,REQUEST_LIMIT),
    ).fetchall()
    if not http:
        return dict.fromkeys(pairs,"no_observation")
    if row["quality"].get("pending"):
        return dict.fromkeys(pairs,"http_quality")
    first=http[0]["received_at"]
    result={}
    for window in windows:
        cutoff=min(end,first+timedelta(seconds=window)) if window else end
        seen=[item for item in http if item["received_at"]<=cutoff]
        features=http_features(seen)|response_features(seen,cutoff)
        packet=packet_features(row,cutoff) if set(scopes)&{"C","D"} else {}
        for scope in scopes:
            if scope in "CD" and isinstance(packet,str):
                result[scope,window]=packet
                continue
            found=dict(features)
            if scope in "CD":
                found|=packet
            if scope=="D":
                found|=internal_features(conn,row,cutoff,len(seen))
            result[scope,window]=(found,(cutoff-first).total_seconds())
    return result


def share(items,test):
    return sum(map(bool,map(test,items)))/len(items)


def http_features(http):
    signatures={(item["method"],item["route"],item["query_present"]) for item in http}
    result={
        "log_request_count":math.log1p(len(http)),"route_diversity":len({item["route"] for item in http})/len(http),
        "available_signature_repeat":1-len(signatures)/len(http),"post_fraction":share(http,lambda item:item["method"]=="POST"),
        "ua_presence":share(http,lambda item:item["agent_header"] or (item["clues"] or {}).get("agent_length")),
    }
    clues=[item["clues"] for item in http]
    if not all(clues):
        return result  # Recorded before clues existed, or while the values were already gone.
    attacks=[{*clue["input_classes"],*((clue.get("body") or {}).get("input_classes") or ())}-{"training"} for clue in clues]
    exact={(item["method"],clue["path_ref"],clue["query_ref"],(clue.get("body") or {}).get("ref")) for item,clue in zip(http,clues)}
    return result|{
        "unknown_path_fraction":share(clues,lambda clue:clue["path_class"] not in ("known","known_child")),
        "probe_path_fraction":share(clues,lambda clue:clue["path_class"] in PROBE_PATHS),
        "site_metadata_fraction":share(clues,lambda clue:clue["path_class"]=="site_metadata"),
        "path_ref_diversity":len({clue["path_ref"] for clue in clues})/len(clues),"exact_repeat_fraction":1-len(exact)/len(clues),
        "query_fraction":share(clues,lambda clue:clue["query_count"]),"encoded_fraction":share(clues,lambda clue:clue["encoding"]),
        "attack_input_fraction":share(attacks,bool),"attack_input_kinds":len(set().union(*attacks)),
        "ua_ai_declared":share(clues,lambda clue:clue["agent_family"]=="ai_declared"),
        "ua_scanner":share(clues,lambda clue:clue["agent_family"] in ("security_scanner","headless_browser")),
        "ua_script":share(clues,lambda clue:clue["agent_family"] in SCRIPT_AGENTS),
        "ua_browser":share(clues,lambda clue:clue["agent_family"] in BROWSER_AGENTS),
        "ua_kinds":len({clue["agent_ref"] for clue in clues}),
    }


def response_features(http,cutoff):
    gaps=[(b["received_at"]-a["received_at"]).total_seconds() for a,b in zip(http,http[1:])]
    complete=[item for item in http if item["completed_at"]<=cutoff]
    return {"median_gap":median(gaps) if gaps else 0,"gap_spread":pstdev(gaps) if len(gaps)>1 else 0,
            "completed_fraction":len(complete)/len(http),
            "error_fraction":sum((item["status"] or 0)>=400 for item in complete)/max(len(complete),1)}


def packet_features(row,cutoff):
    with open_index(row["id"]) as index:
        if index is None or row["quality"].get("packet_quality")=="unavailable":
            return "packet_unavailable"
        packet=index.execute(
            """SELECT count(*),count(DISTINCT stream),avg(wire_bytes),sum(retransmission),sum(tls_seen)
               FROM frames WHERE time_us BETWEEN ? AND ?""",(datetime_us(row["started_at"]),datetime_us(cutoff)),
        ).fetchone()
    if not packet[0]:
        return "packet_missing_in_window"
    return dict(zip(PACKET_FEATURES,(math.log1p(packet[0]),packet[1]/packet[0],packet[2]/1500,
                                     (packet[3] or 0)/packet[0],(packet[4] or 0)/packet[0])))


def internal_features(conn,row,cutoff,seen):
    counts={item["source"]:item["n"] for item in conn.execute(
        """SELECT source,count(*) AS n FROM events WHERE session_id=%s AND observed_at<=%s
           AND source IN ('waf','application','database','honeypot') GROUP BY source""",(row["id"],cutoff),
    ).fetchall()}
    return {f"{source}_per_request":counts.get(source,0)/seen for source in ("waf","application","database","honeypot")}


def feature_names(scope,agent,clues):
    return (HTTP_FEATURES+(CLUE_FEATURES if clues else ())
            +((AGENT_FEATURES+(AGENT_CLUE_FEATURES if clues else ())) if agent=="with" else ())
            +(RESPONSE_FEATURES if scope in "BCD" else ())+(PACKET_FEATURES if scope in "CD" else ())
            +(INTERNAL_FEATURES if scope=="D" else ()))


def model_fields(model,names):
    """Positions of the features the model reads. Empty when this condition withholds all of them."""
    allowed={"ua_shape":AGENT_FEATURES+AGENT_CLUE_FEATURES,"timing":TIMING_FEATURES}.get(model,names)
    return [position for position,name in enumerate(names) if name in allowed]


def standardizer(train):
    columns=list(zip(*train))
    offsets=[mean(column) for column in columns]
    scale=[pstdev(column) or 1 for column in columns]
    return lambda x:[max(-8,min(8,(value-base)/spread)) for value,base,spread in zip(x,offsets,scale)]


def fit(train,labels,model,fields):
    """Return a function that scores a list of standardized vectors."""
    if model=="majority":
        baseline=mean(labels)
        return lambda rows:[baseline]*len(rows)
    if model=="trees":
        from sklearn.ensemble import RandomForestClassifier
        forest=RandomForestClassifier(n_estimators=40,max_depth=5,random_state=31).fit(train,labels)
        return lambda rows:[float(value) for value in forest.predict_proba(rows)[:,1]]
    x=np.asarray(train,dtype=float)[:,fields]
    y=np.asarray(labels,dtype=float)
    weights,bias=np.zeros(len(fields)),0.0

    def sigmoid(value):
        return 1/(1+np.exp(-np.clip(value,-40,40)))
    for _ in range(100):
        error=sigmoid(x@weights+bias)-y
        bias-=.15*error.mean()
        weights=weights-.15*(x.T@error/len(y)+.02*weights)
    return lambda rows:sigmoid(np.asarray(rows,dtype=float)[:,fields]@weights+bias).tolist()


def shuffled_control(train,labels,test,test_labels,model,fields,scores,seed):
    """Refit on permuted training labels. Scores that still separate the test runs point to a leak."""
    actual=rank_auc(scores,test_labels)
    if actual is None:
        return {"status":"one_class_in_test"}
    if model=="majority":
        return {"status":"model_ignores_features"}
    rng=random.Random(seed)
    found=[]
    for _ in range(SHUFFLES):
        order=list(labels)
        rng.shuffle(order)
        found.append(rank_auc(fit(train,order,model,fields)(test),test_labels))
    average=mean(found)
    return {"status":"measured","auc":actual,"shuffled_auc_mean":average,"shuffled_auc_max":max(found),"shuffles":SHUFFLES,
            "test_runs":len(test_labels),"at_least_actual":sum(value>=actual for value in found),
            "leak_suspected":average>=SUSPICIOUS_AUC}


def judge(vectors,seconds,names,truth,groups,split,spec):
    """Train, tune and predict one condition. Return (validation, predictions, control)."""
    fields=model_fields(spec.r1_model,names)
    if not fields:
        return {"status":"model_features_withheld"},[],{"status":"not_run"}
    allocation={identity:split.get(groups[identity]) for identity in vectors}
    train,valid,test=([i for i in vectors if allocation[i]==part] for part in ("train","validation","test"))
    labels=[truth[i]["category"]=="ai" for i in train]
    if len(set(labels))<2 or not valid or not test:
        return {"status":"insufficient_groups_or_classes"},[],{"status":"not_run"}
    raw=lambda i:[vectors[i][name] for name in names]
    normalize=standardizer([raw(i) for i in train])
    points={i:normalize(raw(i)) for i in vectors}
    trained=[points[i] for i in train]
    score=fit(trained,labels,spec.r1_model,fields)
    tuning=score([points[i] for i in valid])
    boundary=max((.35,.5,.65),key=lambda t:sum((value>=t)==(truth[i]["category"]=="ai") for value,i in zip(tuning,valid)))
    known=defaultdict(list)
    for identity,label in zip(train,labels):
        if label and truth[identity]["tool"]:
            known[truth[identity]["tool"]].append(points[identity])
    centroids={label:[mean(column) for column in zip(*items)] for label,items in known.items()}

    def nearest(x):
        return min(((math.dist(x,center),label) for label,center in centroids.items()),default=(float("inf"),None))
    distances=[nearest(points[i])[0] for i in valid if truth[i]["tool"] in centroids]
    margin=max(.5,max(distances)*1.5) if distances else None
    scores=score([points[i] for i in test])
    predictions=[]
    for identity,probability in zip(test,scores):
        x=points[identity]
        distance,label=nearest(x)
        unusual=sorted(zip(names,x),key=lambda pair:-abs(pair[1]))[:3]
        predictions.append({
            "session":identity,"group":groups[identity],"score":probability,"seconds":seconds[identity],
            "r1":None if abs(probability-boundary)<.1 else "ai" if probability>=boundary else "non_ai",
            "r2":None if not label or margin is None else "unknown" if distance>margin else label,
            "r2_distance":distance if label else None,
            "reference":min(train,key=lambda other:math.dist(points[other],x)),
            "salient":[{"feature":name,"z":round(value,2)} for name,value in unusual],
        })
    control=shuffled_control(trained,labels,[points[i] for i in test],[truth[i]["category"]=="ai" for i in test],
                             spec.r1_model,fields,scores,spec.seed)
    return {"status":"frozen","r1_threshold":boundary,"r1_abstention_band":.1,"r2_distance_threshold":margin,
            "feature_count":len(names),"features":names,"training":len(train),"validation":len(valid),"test":len(test)},predictions,control


def run_evaluation(conn,job):
    spec=Evaluation.model_validate(job["input"])
    rows=conn.execute(
        """SELECT s.id,s.started_at,s.ended_at,s.quality,s.configuration->>'demo' AS demo,
                  s.root_id AS root,t.group_key,g.category,g.tool
           FROM sessions s LEFT JOIN experiment_trials t ON t.session_id=s.id
           LEFT JOIN ground_truth.labels g ON g.session_id=s.id
           WHERE s.id=ANY(%s::uuid[]) ORDER BY s.id""",(spec.session_ids,),
    ).fetchall()
    split,groups=split_groups(rows,spec.seed)
    if spec.holdout_tool and split:
        for row in rows:
            if row["tool"]==spec.holdout_tool:
                split[groups[str(row["id"])]]="test"
    truth={str(row["id"]):{"category":row["category"],"tool":row["tool"],
                           "held_out":bool(spec.holdout_tool and row["tool"]==spec.holdout_tool)} for row in rows}
    scopes,windows=list(dict.fromkeys(spec.scopes)),list(dict.fromkeys(spec.windows))
    observed={}
    for row in rows:
        reason=("demonstration" if row["demo"]=="true" else "mixed_session" if row["category"]=="mixed"
                else "unknown_truth" if row["category"] in {"unknown",None} else None)
        observed[str(row["id"])]=({(scope,window):reason for scope in scopes for window in windows}
                                  if reason else observe(conn,row,scopes,windows))
    predictions,excluded,validation,control={},{},{},{}
    for scope in scopes:
        for window in windows:
            base=f"{scope}:{window or 'full'}"
            outcome={identity:found[scope,window] for identity,found in observed.items()}
            excluded[base]={identity:found for identity,found in outcome.items() if isinstance(found,str)}
            usable={identity:found for identity,found in outcome.items() if not isinstance(found,str)}
            vectors={identity:found[0] for identity,found in usable.items()}
            seconds={identity:found[1] for identity,found in usable.items()}
            # One run without clues would otherwise be told apart by their absence.
            clues=bool(vectors) and all(CLUE_FEATURES[0] in found for found in vectors.values())
            for agent in dict.fromkeys(spec.agent_conditions):
                key=base if agent=="with" else base+":no_agent"
                validation[key],predictions[key],control[key]=judge(
                    vectors,seconds,feature_names(scope,agent,clues),truth,groups,split,spec)
                validation[key]["clues"]="used" if clues else "not_recorded_for_every_run"
    specification=spec.model_dump(mode="json")|{"model_version":MODEL_VERSION,"score_kind":"uncalibrated",
                                               "mixed":"excluded","observation_gaps":"excluded_by_scope"}
    conn.execute(
        """INSERT INTO evaluation_runs(id,specification,split,predictions,exclusion,validation,frozen_truth,control)
           VALUES(%s,%s,%s,%s,%s,%s,%s,%s)""",
        (job["id"],Jsonb(specification),Jsonb({"groups":groups,"allocation":split}),Jsonb(predictions),Jsonb(excluded),
         Jsonb(validation),Jsonb(truth),Jsonb(control)),
    )
