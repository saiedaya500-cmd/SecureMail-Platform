"""Logs structurés et traces OpenTelemetry de SecureMail."""
import json
import logging
import os
import sqlite3
import sys
import time

from flask import g, request
from opentelemetry import trace

tracer = trace.get_tracer("securemail")

logger = logging.getLogger("securemail")
logger.setLevel(logging.INFO)
logger.propagate = False
handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(logging.Formatter("%(message)s"))
logger.addHandler(handler)


def log_event(event, level=logging.INFO, **fields):
    """Écrit une ligne JSON, reliée à la trace en cours.

    Le format JSON échappe les retours à la ligne : un utilisateur ne peut pas
    injecter de fausses lignes dans les logs.
    """
    entry = {"level": logging.getLevelName(level).lower(), "event": event, **fields}
    context = trace.get_current_span().get_span_context()

    if context.is_valid:
        entry["trace_id"] = trace.format_trace_id(context.trace_id)

    logger.log(level, json.dumps(entry, ensure_ascii=False))


class TracedConnection(sqlite3.Connection):
    """Connexion SQLite qui crée une étape de trace pour chaque requête SQL."""

    def execute(self, sql, *args):
        # Seul le texte SQL est enregistré, jamais les valeurs des paramètres.
        statement = " ".join(sql.split())
        with tracer.start_as_current_span(
            f"sqlite {statement.split(' ', 1)[0]}",
            attributes={"db.system": "sqlite", "db.statement": statement},
        ):
            return super().execute(sql, *args)


def setup_observability(app):
    @app.before_request
    def start_timer():
        g.start_time = time.perf_counter()

    @app.after_request
    def log_request(response):
        # Prometheus lit /metrics toutes les 5 secondes : inutile dans les logs.
        if request.path != "/metrics":
            level = logging.INFO
            if response.status_code >= 500:
                level = logging.ERROR
            elif response.status_code >= 400:
                level = logging.WARNING

            log_event(
                "http_request",
                level,
                method=request.method,
                path=request.path,
                status=response.status_code,
                duration_ms=round((time.perf_counter() - g.start_time) * 1000, 1),
                ip=request.remote_addr,
            )
        return response

    # Sans adresse de collecteur (tests, pipeline), les traces sont désactivées.
    if os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT"):
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        from opentelemetry.instrumentation.flask import FlaskInstrumentor
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor

        provider = TracerProvider()
        provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
        trace.set_tracer_provider(provider)
        FlaskInstrumentor().instrument_app(app, excluded_urls="/metrics,/static/")
