import json
from pathlib import Path

from backend.contracts import ObservationEvent


def render_event_schema() -> str:
    schema = ObservationEvent.model_json_schema()
    schema.update({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "urn:agentscope:event:1",
        "allOf": [{
            "if": {"properties": {"evidence": {"const": "inferred"}}, "required": ["evidence"]},
            "then": {"properties": {"evidence_event_ids": {"minItems": 1}}, "required": ["evidence_event_ids"]},
        }],
    })
    for field in ("observed_at", "ingested_at"):
        schema["properties"][field]["pattern"] = r"(?:Z|\+00:00)$"
    return json.dumps(schema, indent=2, ensure_ascii=False) + "\n"


if __name__ == "__main__":
    Path(__file__).with_name("event-v1.schema.json").write_text(render_event_schema(), encoding="utf-8")
