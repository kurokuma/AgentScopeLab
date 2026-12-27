import json
import os
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from uuid import uuid4

from pydantic import BaseModel, Field, model_validator

MIB = 1024 * 1024
CONTROL = Path("/var/lib/lab-capture-control")
RAW = Path("/var/lib/lab-capture")
INDEX = Path("/var/lib/lab-packet-index")


class Capture(BaseModel):
    enabled: bool = False
    interface: str = Field(default="any", pattern=r"^(?:any|[a-zA-Z][a-zA-Z0-9_.-]{0,14})$")
    client: IPv4Address | None = None
    server: IPv4Address | None = None
    ports: list[int] = Field(default_factory=lambda: [8080, 8443], min_length=1, max_length=2)
    segment_seconds: int = Field(default=15, ge=2, le=300)
    segment_mib: int = Field(default=8, ge=1, le=32)
    max_mib: int = Field(default=64, ge=2, le=256)
    minimum_free_mib: int = Field(default=128, ge=16, le=1024 * 1024)
    retention_hours: int = Field(default=0, ge=0, le=168)  # 0 keeps the files until the session is deleted.
    ring: bool = False

    @model_validator(mode="after")
    def validate_limits(self):
        if not set(self.ports) <= {8080, 8443} or len(set(self.ports)) != len(self.ports):
            raise ValueError("capture ports must be distinct exercise ports")
        if self.enabled and self.client is None:
            raise ValueError("capture requires an explicit IPv4 client")
        if self.max_mib < 2 * self.segment_mib:
            raise ValueError("capture limit must fit two segments")
        return self

    def validate_scope(self, mode, allowed):
        if self.client not in IPv4Network(allowed, strict=False):
            raise ValueError("capture client must match the target ingress ACL")
        if mode == "linux_host" and (self.interface == "any" or self.server is None):
            raise ValueError("host capture requires a specific interface and server address")

    def bpf(self):
        listening = " or ".join(f"dst port {port}" for port in self.ports)
        answering = " or ".join(f"src port {port}" for port in self.ports)
        destination = f" and dst host {self.server}" if self.server else ""
        source = f" and src host {self.server}" if self.server else ""
        return (
            f"ip and tcp and ((src host {self.client}{destination} and ({listening})) "
            f"or (dst host {self.client}{source} and ({answering})))"
        )


def read_json(path):
    try:
        return json.loads(path.read_bytes())
    except (OSError, ValueError):
        return None


def write_json(path, value):
    temporary = path.with_name(f".{path.name}.{uuid4().hex}.tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            json.dump(value, output, separators=(",", ":"))
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)
