"""
Controlled container startup launcher for ZeroPhish Backend.

Runs Alembic schema migrations once before uvicorn forks multiple workers,
preventing multi-worker DDL races when RUN_MIGRATIONS=true (default in container startup).
"""

from __future__ import annotations

import logging
import os
import subprocess
import sys

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] start: %(message)s")
logger = logging.getLogger("zerophish.start")


def main() -> None:
    run_migrations = os.getenv("RUN_MIGRATIONS", "true").strip().lower() in ("1", "true", "yes")
    if run_migrations and os.getenv("DATABASE_URL"):
        logger.info("Running pre-start database migrations (alembic upgrade head)...")
        res = subprocess.run([sys.executable, "-m", "alembic", "-c", "alembic.ini", "upgrade", "head"])
        if res.returncode != 0:
            logger.critical("Pre-start database migrations failed with exit code %d", res.returncode)
            sys.exit(res.returncode)
        logger.info("Pre-start database migrations completed.")

    host = os.getenv("GATEWAY_HOST", "0.0.0.0")
    port = os.getenv("GATEWAY_PORT", "8001")
    workers = os.getenv("WEB_CONCURRENCY", os.getenv("UVICORN_WORKERS", "4"))

    cmd = [
        sys.executable,
        "-m",
        "uvicorn",
        "gateway:app",
        "--host",
        host,
        "--port",
        str(port),
        "--workers",
        str(workers),
    ]
    logger.info("Launching ZeroPhish Gateway: %s", " ".join(cmd))
    os.execvp(sys.executable, cmd)


if __name__ == "__main__":
    main()
