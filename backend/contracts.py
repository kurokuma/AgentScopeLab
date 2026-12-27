from datetime import datetime, timedelta
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, JsonValue, field_validator, model_validator


class ObservationEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1]
    event_id: UUID
    session_id: UUID
    seq: Annotated[int, Field(ge=1)]
    observed_at: datetime
    ingested_at: datetime
    source: Annotated[str, Field(min_length=1, max_length=48, pattern=r"^[a-z][a-z0-9_]*$")]
    kind: Annotated[str, Field(min_length=1, max_length=96, pattern=r"^[a-z][a-z0-9_.]*$")]
    request_id: Annotated[str, Field(max_length=128)] | None
    connection_id: Annotated[str, Field(max_length=128)] | None
    trace_id: Annotated[str, Field(max_length=128)] | None
    config_rev: Annotated[int, Field(ge=1)]
    evidence: Literal["observed", "confirmed", "inferred", "unknown"]
    evidence_event_ids: list[UUID] = Field(default_factory=list, max_length=100)
    data: dict[str, JsonValue]

    @field_validator("observed_at", "ingested_at")
    @classmethod
    def require_utc(cls, value):
        if value.utcoffset() != timedelta(0):
            raise ValueError("timestamp must be in UTC")
        return value

    @model_validator(mode="after")
    def require_inference_evidence(self):
        if self.evidence == "inferred" and not self.evidence_event_ids:
            raise ValueError("an inferred event requires evidence event IDs")
        return self
