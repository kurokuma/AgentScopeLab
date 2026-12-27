from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from starlette.exceptions import HTTPException

from lab_policy import IMAGE_PATHS
from target import decoys
from target.observation import ObserveTarget
from target.shop import not_found, ready, router, setup

STYLESHEET = Path(__file__).with_name("catalog.css")
IMAGES = Path(__file__).with_name("assets")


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


@app.get("/assets/{name}", include_in_schema=False)
def picture(name: str):
    if f"/assets/{name}" not in IMAGE_PATHS:
        raise HTTPException(404)
    return FileResponse(IMAGES / name, media_type="image/svg+xml", headers={"Cache-Control": "public, max-age=86400"})


@app.exception_handler(HTTPException)
def failed(request, error):
    response = not_found(request.scope["path"], error.status_code)
    response.headers.update(error.headers or {})
    return response


app.add_api_route("/healthz", ready, methods=["GET"], include_in_schema=False)
app.include_router(decoys.router)
app.include_router(router)
