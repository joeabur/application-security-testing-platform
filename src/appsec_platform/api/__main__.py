"""Run the API with structured JSON logging: python -m appsec_platform.api."""

from __future__ import annotations

import uvicorn

from appsec_platform.api.app import create_app
from appsec_platform.core.config import get_settings
from appsec_platform.core.logging import configure_logging


def main() -> None:
    settings = get_settings()
    configure_logging(settings.log_level)
    # log_config=None keeps uvicorn's loggers on our JSON root handler.
    uvicorn.run(
        create_app(settings=settings),
        host=settings.api_host,
        port=settings.api_port,
        log_config=None,
        access_log=True,
    )


if __name__ == "__main__":
    main()
