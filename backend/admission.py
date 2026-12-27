from typing import Annotated

import psycopg
from fastapi import FastAPI, Header, HTTPException, Response

from backend.db import connect

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


@app.get("/admit")
def admit(x_request_id: Annotated[str, Header(pattern=r"^[0-9a-f]{32}$")]):
    try:
        with connect() as conn:
            receipt = conn.execute("SELECT * FROM lab_admit(%s)", (x_request_id,)).fetchone()
    except psycopg.Error:
        raise HTTPException(503, "Admission unavailable") from None
    return Response(status_code=204, headers={
        "X-Lab-Session": str(receipt["run_id"] or ""),
        "X-Lab-Generation": str(receipt["active_generation"]),
    })


@app.get("/healthz")
def health():
    with connect() as conn:
        conn.execute("SELECT 1")
    return {"status": "ready"}
