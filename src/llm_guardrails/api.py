"""Guardrails as a sidecar service any LLM app can call before and after its model."""

from fastapi import FastAPI
from pydantic import BaseModel, Field

from .guardrails import Guardrails


class TextIn(BaseModel):
    text: str = Field(max_length=100_000)


def create_app(guards: Guardrails | None = None) -> FastAPI:
    app = FastAPI(title="LLM guardrails", version="0.1.0")
    g = guards or Guardrails()

    @app.get("/healthz")
    def health() -> dict:
        return {"status": "ok"}

    @app.post("/v1/guard/input")
    def guard_input(body: TextIn) -> dict:
        return g.check_input(body.text).to_dict()

    @app.post("/v1/guard/output")
    def guard_output(body: TextIn) -> dict:
        return g.check_output(body.text).to_dict()

    return app


app = create_app()
