from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse

from target import decoys
from target.observation import ObserveTarget
from target.shop import ready, router, setup

STYLESHEET = Path(__file__).with_name("catalog.css")


@asynccontextmanager
async def lifespan(_app):
    setup()
    decoys.setup()
    yield


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(ObserveTarget)


@app.get("/assets/catalog.css", include_in_schema=False)
def stylesheet():
    return FileResponse(STYLESHEET, media_type="text/css")


app.add_api_route("/healthz", ready, methods=["GET"], include_in_schema=False)
app.include_router(decoys.router)
app.include_router(router)
