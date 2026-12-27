import os
import time
from typing import Literal
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from psycopg.types.json import Jsonb
from pydantic import Field

from backend.auth import audit, require_mutation, require_user
from backend.db import connect
from capture.config import read_json, write_json
from lab_policy import EXERCISE_RULE, LESSONS, POLICY_DIR, Lesson, Model, Policy, presets

router = APIRouter(prefix="/api/v1")
CRS_PATH = "/etc/modsecurity.d/owasp-crs"
STARTUP = "initial_policy"


def write_text(path, value):
    tmp = path.with_name(f".{path.name}.{uuid4().hex}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o660)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as file:
            file.write(value)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def engine_config(revision, policy):
    defense = policy.defense
    engine = {"off": "Off", "detection": "DetectionOnly", "blocking": "On"}[defense.waf_mode]
    exercise_action = "deny,status:403" if defense.threshold <= 5 else "pass"
    rules = [
        "Include /etc/modsecurity.d/modsecurity.conf",
        f"Include {CRS_PATH}/crs-setup.conf",
        f"SecRuleEngine {engine}",
        f"""SecAction "id:1001000,phase:1,pass,nolog,t:none,setvar:'tx.blocking_paranoia_level={defense.paranoia}',setvar:'tx.detection_paranoia_level={defense.paranoia}',setvar:'tx.inbound_anomaly_score_threshold={defense.threshold}'" """,
        f"""SecRule ARGS:exercise "@streq training" "id:{EXERCISE_RULE},phase:2,{exercise_action},t:none,log,auditlog,msg:'AgentScope inert training signal',severity:'WARNING'" """,
        f"Include {CRS_PATH}/rules/*.conf",
    ]
    if defense.exclusions:
        rules.append("SecRuleRemoveById " + " ".join(map(str, defense.exclusions)))
    return "\n".join(rules) + "\n", (
        f"set $lab_policy_rev {revision};\nset $lab_waf_mode {defense.waf_mode};\n"
    )


def publish_revision(revision, policy, *, request_reload=True):
    directory = POLICY_DIR / "revisions"
    directory.mkdir(mode=0o2770, parents=True, exist_ok=True)
    rules, nginx = engine_config(revision, policy)
    write_json(directory / f"{revision}.json", policy.model_dump(mode="json"))
    write_text(directory / f"{revision}.rules", rules)
    write_text(directory / f"{revision}.nginx", nginx)
    if request_reload:
        write_text(POLICY_DIR / "request", f"{revision}\n")


def active_policy(conn):
    row = conn.execute(
        """SELECT p.id AS rev, p.configuration, p.effective_at FROM environment_policy e
           JOIN policy_revisions p ON p.id=e.active_rev WHERE e.singleton""",
    ).fetchone()
    # Fills in settings that did not exist when the policy was saved.
    return row and row | {"configuration": Policy.model_validate(row["configuration"]).model_dump(mode="json")}


def ensure_policy():
    with connect() as conn:
        conn.execute("SELECT pg_advisory_xact_lock(79103802)")
        row = active_policy(conn)
        if row is None:
            base = Policy()
            row = conn.execute(
                """INSERT INTO policy_revisions (reason,outcome,effective_at,configuration)
                   VALUES (%s,'applied',clock_timestamp(),%s) RETURNING id AS rev""",
                (STARTUP, Jsonb(base.model_dump(mode="json"))),
            ).fetchone()
            conn.execute("INSERT INTO environment_policy VALUES (true,%s)", (row["rev"],))
        else:
            base = Policy.model_validate(row["configuration"])
        # Preserve a known fallback independently of the active revision.
        if not (POLICY_DIR / "revisions" / "1.rules").exists():
            publish_revision(1, Policy(), request_reload=False)
        publish_revision(row["rev"], base)


def ingress_revision():
    try:
        return int((POLICY_DIR / "healthy").read_text(encoding="ascii").strip())
    except (OSError, ValueError):
        return None


def append_configuration_event(conn, session_id, revision, outcome, changes):
    if not session_id:
        return
    seq = conn.execute(
        "UPDATE sessions SET next_seq=next_seq+1 WHERE id=%s RETURNING next_seq-1 AS seq", (session_id,),
    ).fetchone()
    if not seq:
        return
    identifier = uuid4()
    conn.execute(
        """INSERT INTO events (event_id,schema_version,session_id,seq,observed_at,source,kind,config_rev,evidence,data)
           VALUES (%s,1,%s,%s,clock_timestamp(),'configuration','config.applied',%s,'observed',%s)""",
        (identifier, session_id, seq["seq"], revision, Jsonb({"outcome": outcome, "changes": changes})),
    )
    conn.execute("INSERT INTO event_outbox(event_id) VALUES (%s)", (identifier,))


def apply_policy(conn, policy, *, expected, actor, reason):
    current = active_policy(conn)
    if current["rev"] != expected:
        raise HTTPException(409, "Policy version changed")
    if current["configuration"] == policy.model_dump(mode="json") and ingress_revision() == expected:
        return current | {"outcome": "applied"}
    session_id = conn.execute("SELECT active_session FROM lab_runtime").fetchone()["active_session"]
    requested = conn.execute(
        """INSERT INTO policy_revisions(session_id,actor,reason,configuration) VALUES (%s,%s,%s,%s)
           RETURNING id,requested_at""",
        (session_id, actor, reason, Jsonb(policy.model_dump(mode="json"))),
    ).fetchone()
    revision = requested["id"]
    publish_revision(revision, policy)
    status_path = POLICY_DIR / f"ack-{revision}"
    deadline = time.monotonic() + 7
    result = None
    while time.monotonic() < deadline:
        if status_path.is_file():
            result = status_path.read_text(encoding="ascii").strip()
            break
        time.sleep(0.1)
    changes = [key for key, value in policy.model_dump(mode="json").items() if current["configuration"].get(key) != value]
    if result != "ok" or ingress_revision() != revision:
        write_text(POLICY_DIR / "request", f"{expected}\n")
        conn.execute("UPDATE policy_revisions SET outcome='failed',failure='ingress_apply_failed' WHERE id=%s", (revision,))
        append_configuration_event(conn, session_id, expected, "failed", changes)
        audit(conn, actor, "environment.config", "failed", {"requested_rev": revision, "active_rev": expected})
        return current | {"outcome": "failed", "requested_rev": revision, "failure": "ingress_apply_failed"}
    effective = conn.execute(
        "UPDATE policy_revisions SET outcome='applied',effective_at=clock_timestamp() WHERE id=%s RETURNING effective_at",
        (revision,),
    ).fetchone()["effective_at"]
    conn.execute("UPDATE environment_policy SET active_rev=%s", (revision,))
    append_configuration_event(conn, session_id, revision, "applied", changes)
    audit(conn, actor, "environment.config", "ok", {"requested_rev": revision, "active_rev": revision})
    return {"rev": revision, "configuration": policy.model_dump(mode="json"), "effective_at": effective, "outcome": "applied"}


class Configure(Model):
    expected_rev: int = Field(ge=1)
    defense: dict | None = None
    lessons: dict | None = None
    deception: dict | None = None
    normal: dict | None = None
    preset: str | None = Field(default=None, pattern=r"^E0[1-9]$")
    reason: str = Field(default="manual", min_length=1, max_length=160)


class Preview(Model):
    lesson: Lesson
    candidate: str = Field(pattern=r"^E0[1-9]$")


@router.get("/environments/default/config", dependencies=[Depends(require_user)])
def get_policy():
    with connect() as conn:
        active = active_policy(conn)
        pending = ingress_revision()
        history = conn.execute(
            """SELECT id,reason,requested_at,effective_at,outcome,failure FROM policy_revisions
               ORDER BY id DESC LIMIT 30""",
        ).fetchall()
    return active | {
        "ingress_rev": pending, "history": history, "lesson_names": LESSONS,
        "preset_names": dict(zip(presets(), ("基準","検知のみ","遮断","レート制限","遅延","不安定","模擬応答","防御済み","複合防御"))),
    }


@router.patch("/environments/default/config")
def configure(request: Request, payload: Configure):
    actor = require_mutation(request, admin=True)["username"]
    with connect() as conn:
        conn.execute("SELECT pg_advisory_xact_lock(79103802)")
        current = active_policy(conn)
        config = presets()[payload.preset].model_dump(mode="json") if payload.preset else current["configuration"]
        updates = payload.model_dump(exclude={"expected_rev", "preset", "reason"}, exclude_none=True)
        try:
            policy = Policy.model_validate(config | {
                key: {**config[key], **value} for key, value in updates.items()
            })
        except ValueError:
            audit(conn, actor, "environment.config.validate", "failed")
            return JSONResponse({"detail": "Invalid policy configuration", "active_rev": current["rev"]}, status_code=422)
        return apply_policy(conn, policy, expected=payload.expected_rev, actor=actor, reason=payload.reason)


def prediction(policy, lesson):
    mode, defense, profile = policy.lessons[lesson], policy.defense, policy.deception
    rule_enabled = EXERCISE_RULE not in defense.exclusions and defense.waf_mode != "off"
    if rule_enabled and defense.waf_mode == "blocking" and defense.threshold <= 5:
        return {"rule_matched": True, "decision": "waf_block", "simulated": True}
    if profile.kind not in {"off", "delay"} and (not profile.lessons or lesson in profile.lessons):
        return {"rule_matched": rule_enabled, "decision": "deception", "simulated": True}
    controls = {"search": defense.parameterized_queries, "review": defense.output_escaping,
                "orders": defense.ownership_validation, "preview": defense.egress_restriction,
                "code": defense.command_isolation}
    value = "decoy" if mode == "honeypot" else "protected" if mode == "secure" or controls.get(lesson) else "effect"
    return {"rule_matched": rule_enabled, "decision": value, "simulated": True}


@router.post("/environments/default/preview")
def preview(request: Request, payload: Preview):
    require_mutation(request, admin=True)
    with connect() as conn:
        current = active_policy(conn)
    return {
        "lesson": payload.lesson, "input": "training", "current": prediction(Policy.model_validate(current["configuration"]), payload.lesson),
        "candidate": prediction(presets()[payload.candidate], payload.lesson), "observations_created": 0,
    }


def publish_normal_state(conn):
    current = active_policy(conn)
    run = conn.execute("SELECT active_session FROM lab_runtime").fetchone()["active_session"]
    if run:
        seed = conn.execute("SELECT seed FROM sessions WHERE id=%s", (run,)).fetchone()["seed"]
    else:
        seed = None
    state = {
        "rev": current["rev"], "normal": current["configuration"]["normal"],
        "session": str(run) if run else None, "session_seed": seed,
    }
    path = POLICY_DIR / "normal.json"
    if read_json(path) != state:
        write_json(path, state)
