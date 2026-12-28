"""FastAPI application factory."""

from __future__ import annotations

from fastapi import FastAPI
from sqlalchemy.orm import Session, sessionmaker

from appsec_platform.api import health, jobs, uploads
from appsec_platform.api.errors import install_error_handlers
from appsec_platform.api.ratelimit import ApiRateLimiter
from appsec_platform.core.config import Settings, get_settings
from appsec_platform.db.session import create_db_engine, create_session_factory
from appsec_platform.findings.aliases import load_rule_aliases
from appsec_platform.findings.owasp import load_owasp_map
from appsec_platform.findings.redact import load_redactor
from appsec_platform.scanners.config import ScannersConfig, load_scanners_config
from appsec_platform.scope.models import Allowlist, load_allowlist


def create_app(
    *,
    settings: Settings | None = None,
    session_factory: sessionmaker[Session] | None = None,
    limiter: ApiRateLimiter | None = None,
    scanners_config: ScannersConfig | None = None,
    allowlist: Allowlist | None = None,
) -> FastAPI:
    settings = settings or get_settings()
    if session_factory is None:
        engine = create_db_engine(settings)
        session_factory = create_session_factory(engine)
    if limiter is None:
        limiter = ApiRateLimiter(
            token_rate=settings.api_token_rate_rps,
            token_burst=settings.api_token_rate_burst,
            target_rate=settings.api_target_rate_rps,
            target_burst=settings.api_target_rate_burst,
        )
    if scanners_config is None:
        scanners_config = load_scanners_config(settings.scanners_config_path)
    if allowlist is None:
        allowlist = load_allowlist(settings.allowlist_path)

    app = FastAPI(
        title="application-security-testing-platform",
        version="0.1.0",
        description="Scope-enforced security scanning API (lab targets only).",
    )
    app.state.settings = settings
    app.state.session_factory = session_factory
    app.state.limiter = limiter
    app.state.scanners_config = scanners_config
    app.state.allowlist = allowlist
    app.state.rule_aliases = load_rule_aliases(settings.rule_aliases_path)
    app.state.owasp_map = load_owasp_map(settings.owasp_map_path)
    app.state.redactor = load_redactor(settings.redaction_config_path)

    install_error_handlers(app)
    app.include_router(health.router)
    app.include_router(uploads.router)
    app.include_router(jobs.router)
    return app
