from contextlib import asynccontextmanager
import os
from typing import AsyncGenerator
from fastapi import FastAPI
from sqlalchemy import Engine

from cspm.api.routes import router
from cspm.api.scheduler import configure_scheduler, get_scheduler


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    enable_sched = getattr(app.state, "enable_scheduler", None)
    if enable_sched is None:
        flag = os.environ.get("CSPM_ENABLE_SCHEDULER", "true").lower()
        enable_sched = flag not in ("0", "false", "no", "off")

    sched = get_scheduler()
    if enable_sched:
        configure_scheduler(sched, engine=getattr(app.state, "engine", None))
        if not sched.running:
            sched.start()

    try:
        yield
    finally:
        if sched.running:
            sched.shutdown(wait=False)


def create_app(
    db_engine: Engine | None = None,
    enable_scheduler: bool | None = None,
) -> FastAPI:
    app = FastAPI(
        title="CSPM API",
        description="Cloud Security Posture Management REST API",
        version="0.1.0",
        lifespan=lifespan,
    )
    app.state.engine = db_engine
    app.state.enable_scheduler = enable_scheduler
    app.include_router(router)
    return app


app: FastAPI = create_app()
