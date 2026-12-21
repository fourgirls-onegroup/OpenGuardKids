import asyncio
import logging
from contextlib import asynccontextmanager, suppress
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool

from .config import settings
from .db import SessionLocal, engine
from .models import Base
from .routers import (audit, auth, child_requests, children, commands, enroll,
                      events, policy, privacy, reports, tasks)
from .services.retention import purge_old
from .triggers import install_triggers

log = logging.getLogger("ogk.purge")

def _run_purge() -> dict:
    with SessionLocal() as db:
        return purge_old(db)

async def _purge_loop():
    while True:
        try:
            counts = await run_in_threadpool(_run_purge)
            log.info("purge: %s", counts)
        except Exception:
            log.exception("purge failed")
        await asyncio.sleep(settings.PURGE_INTERVAL_SEC)

@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(engine)
    install_triggers(engine)
    task = None
    if settings.PURGE_INTERVAL_SEC > 0:
        task = asyncio.create_task(_purge_loop())
    try:
        yield
    finally:
        if task:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task

app = FastAPI(title="OGK-Server", lifespan=lifespan)
app.include_router(auth.router)
app.include_router(children.router)
app.include_router(enroll.router)
app.include_router(policy.router)
app.include_router(events.router)
app.include_router(commands.router)
app.include_router(reports.router)
app.include_router(audit.router)
app.include_router(privacy.router)
app.include_router(child_requests.router)
app.include_router(tasks.router)

# Dashboard phụ huynh: mở https://<server>/dashboard/ (cùng origin với API nên cookie phiên và CSRF hoạt động)
_DASH = Path(__file__).resolve().parents[2] / "dashboard"
if _DASH.is_dir():
    app.mount("/dashboard", StaticFiles(directory=_DASH, html=True), name="dashboard")

    @app.get("/", include_in_schema=False)
    def root_redirect():
        return RedirectResponse(url="/dashboard/")

