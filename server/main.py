"""Runs the server: python -m server.main [--host ADDRESS] [--port PORT] [--env-file FILE]

Settings come from environment variables, then from .env in the project folder."""

import argparse
import logging
import os
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Request, Response
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from common.integrity import ROOT, code_hash
from server import __version__
from server.api import actions, admin, agents, alerts, dashboard
from server.config import Settings, load_settings, read_env_file
from server.db import open_database
from server.engine.anomaly import AnomalyMonitor
from server.engine.detector import Detector
from server.engine.rules import RuleError, load_rules
from server.live import Broadcaster
from server.models import Baseline
from server.ratelimit import make_limiters
from server.sessions import Sessions

# Longer than the agent's heartbeat, so that it can keep using one connection.
KEEP_ALIVE_SECONDS = 75

DASHBOARD = Path(__file__).parent.parent / "dashboard"
DASHBOARD_HEADERS = {
    # Event text comes from attackers. Even if some of it got into the page as HTML, the
    # browser would run no script that is not one of our own files.
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; "
    "img-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; "
    "frame-ancestors 'none'",
    "Cache-Control": "no-cache",
}


def create_app(settings: Settings) -> FastAPI:
    app = FastAPI(title="SentinelLite", version=__version__)
    app.state.settings = settings
    app.state.detector = Detector(load_rules(settings.rules_dir))
    app.state.broadcaster = Broadcaster()
    app.state.sessions = Sessions()
    app.state.engine = open_database(settings.database_url)
    app.state.limiters = make_limiters()
    app.state.agent_hashes = expected_agent_hashes(settings)
    app.state.anomaly = AnomalyMonitor()
    with Session(app.state.engine) as session:
        for baseline in session.scalars(select(Baseline)):
            app.state.anomaly.set_model(baseline.host_id, baseline.model)
    app.include_router(agents.router)
    app.include_router(actions.agent_router)
    app.include_router(actions.admin_router)
    app.include_router(admin.router)
    app.include_router(alerts.router)
    app.include_router(dashboard.router)
    app.include_router(dashboard.protected)
    app.mount("/dashboard", StaticFiles(directory=DASHBOARD, html=True))

    @app.middleware("http")
    async def add_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/dashboard"):
            response.headers.update(DASHBOARD_HEADERS)
        else:
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.get("/", include_in_schema=False)
    def home() -> RedirectResponse:
        return RedirectResponse("/dashboard/")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    return app


def expected_agent_hashes(settings: Settings) -> set[str]:
    """The agent code the server has itself, plus any versions named in the settings."""
    hashes = {h.strip().lower() for h in settings.agent_hashes.split(",") if h.strip()}
    if (ROOT / "agent").is_dir():
        hashes.add(code_hash(ROOT))
    return hashes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="server", description="SentinelLite server")
    parser.add_argument("--host", help="address to listen on (default: SENTINEL_BIND)")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--env-file", type=Path, help="settings file (default: .env)")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    env_file = args.env_file or ROOT / ".env"
    try:
        # The default file is optional, but one that was asked for must be there.
        from_file = read_env_file(env_file) if args.env_file or env_file.exists() else {}
    except (OSError, UnicodeDecodeError) as error:
        logging.error("cannot read %s: %s", env_file, error)
        return 2
    try:
        settings = load_settings({**from_file, **os.environ})
    except ValidationError as error:
        for problem in error.errors():
            name = f"SENTINEL_{str(problem['loc'][0]).upper()}"
            logging.error("%s: %s", name, problem["msg"])
        logging.error("set these in %s, see .env.example", env_file)
        return 2
    try:
        app = create_app(settings)
    except RuleError as error:
        logging.error("cannot load the rules: %s", error)
        return 2
    logging.info("loaded %d rules", len(app.state.detector.rules))
    uvicorn.run(
        app,
        host=args.host or settings.bind,
        port=args.port,
        timeout_keep_alive=KEEP_ALIVE_SECONDS,
        server_header=False,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
