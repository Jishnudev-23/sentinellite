"""Runs the server: python -m server.main [--host ADDRESS] [--port PORT]"""

import argparse
import logging
import sys

import uvicorn
from fastapi import FastAPI
from pydantic import ValidationError

from server import __version__
from server.api import admin, agents, alerts
from server.config import Settings, load_settings
from server.db import open_database
from server.engine.detector import Detector
from server.engine.rules import RuleError, load_rules

# Longer than the agent's heartbeat, so that it can keep using one connection.
KEEP_ALIVE_SECONDS = 75


def create_app(settings: Settings) -> FastAPI:
    app = FastAPI(title="SentinelLite", version=__version__)
    app.state.settings = settings
    app.state.detector = Detector(load_rules(settings.rules_dir))
    app.state.engine = open_database(settings.database_url)
    app.include_router(agents.router)
    app.include_router(admin.router)
    app.include_router(alerts.router)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    return app


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="server", description="SentinelLite server")
    parser.add_argument("--host", default="127.0.0.1", help="address to listen on")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        settings = load_settings()
    except ValidationError as error:
        for problem in error.errors():
            name = f"SENTINEL_{str(problem['loc'][0]).upper()}"
            logging.error("%s: %s", name, problem["msg"])
        return 2
    try:
        app = create_app(settings)
    except RuleError as error:
        logging.error("cannot load the rules: %s", error)
        return 2
    logging.info("loaded %d rules", len(app.state.detector.rules))
    uvicorn.run(
        app,
        host=args.host,
        port=args.port,
        timeout_keep_alive=KEEP_ALIVE_SECONDS,
        server_header=False,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
