"""The single wrapper every model call goes through (HANDOFF Phase 1).

One request builder and one response handler for both lanes. It never sends
tools or tool_choice (article text is untrusted input, read as data only), never
sends temperature or a disabled-thinking setting (the current API rejects both;
effort is the only depth control), caches the frozen system prompt, logs every
response, handles refusals by walking the fallback chain, and routes anything it
cannot use to analyst review.
"""

from __future__ import annotations

import logging
import os
import sqlite3
from dataclasses import dataclass
from typing import Any, Protocol

from pydantic import BaseModel

from .. import db
from .config import LLMConfig, TaskSpec
from . import usage

log = logging.getLogger(__name__)

# The project reads its key from this variable (not the SDK's default
# ANTHROPIC_API_KEY), so this project can keep its own key separate from any
# other Anthropic work. Set it with:
#     export ANTHROPIC_API_KEY_VALID="your-key"
API_KEY_ENV = "ANTHROPIC_API_KEY_VALID"


def build_sdk_client(max_retries: int) -> Any:
    """Construct the real Anthropic client. The key comes from API_KEY_ENV; if
    that variable is unset, api_key is None and the SDK falls back to its own
    resolution (the default ANTHROPIC_API_KEY, then an `ant auth login`
    profile). The key is never written to disk, logs, or reports."""
    import anthropic

    return anthropic.Anthropic(api_key=os.environ.get(API_KEY_ENV), max_retries=max_retries)


# The variables the SDK resolves a key from. The project's own API_KEY_ENV first.
_CREDENTIAL_ENVS = (API_KEY_ENV, "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN")


def credentials_available() -> bool:
    """True when a credential is present in the environment, checked without any
    network call or client construction. This matters because the SDK constructs
    successfully with no key and only raises at request time, so the pipeline
    cannot tell 'no key' from 'client built' by construction alone. An `ant auth
    login` profile is not detected here: set one of the environment variables to
    enable the model stage. Lets the pipeline skip model work cleanly instead of
    crashing when no key is set."""
    return any(os.environ.get(name) for name in _CREDENTIAL_ENVS)

# Wrap untrusted article text in this block so the model treats it as data. The
# delimiter is HTML-neutralized inside the body (see wrap_untrusted), so text
# that itself contains the closing tag cannot end the block early.
_DELIM = "untrusted_source_text"


class ModelUnavailable(RuntimeError):
    """The API could not serve the call for a reason the pipeline should treat as
    'try later', not a bug: credit exhausted, authentication, rate limit after
    the SDK's own retries, or a transport failure. The caller queues the work and
    keeps its deterministic stages running. Mapped in one place (_create) so the
    exact credit-exhaustion shape can be narrowed after the first live failure."""


def sdk_unavailable(exc: Exception) -> ModelUnavailable | None:
    """If `exc` is an SDK failure the pipeline should treat as 'try later', log a
    warning and return a ModelUnavailable carrying the detail; otherwise return
    None so the caller re-raises. The mapping is deliberately broad: a low credit
    balance surfaces as a 400 invalid_request_error, so 400s are not excluded.
    That means permanent errors (a bad key, a mistyped model id, a schema the API
    rejects) also map here, which is why every one is logged with its class and
    status and its text is stored on the queued row, instead of being swallowed.
    Narrow this only after a live failure shows the real credit-exhaustion shape."""
    import anthropic

    # The SDK raises a plain TypeError at request time when it cannot resolve any
    # credential. Treat that as 'try later' too, so a stage that somehow reaches
    # the API with no key queues the work instead of crashing the whole run.
    if isinstance(exc, TypeError) and "authentication" in str(exc).lower():
        log.warning("Model API unavailable: no credential could be resolved")
        return ModelUnavailable("no credential could be resolved")
    if isinstance(
        exc,
        (anthropic.APIStatusError, anthropic.APIConnectionError, anthropic.APITimeoutError),
    ):
        status = getattr(exc, "status_code", None)
        request_id = getattr(exc, "request_id", None)
        message = getattr(exc, "message", None) or str(exc)
        # Log the class, status, request id and message only; never the request
        # body or headers (they can carry article text or the key).
        log.warning(
            "Model API unavailable: %s status=%s request_id=%s: %s",
            type(exc).__name__, status, request_id, message,
        )
        return ModelUnavailable(f"{type(exc).__name__} status={status}: {message}")
    return None


class Guard(Protocol):
    """What the client needs from the budget guard (valid.llm.budget.BudgetGuard)."""

    def allows(self, lane: str) -> bool: ...
    def cycle_start(self) -> str: ...


@dataclass
class ModelResult:
    """The outcome of one task call. `ok` is True only when `parsed` holds a
    validated object. Otherwise `review_reason` says why: a refusal that
    exhausted its fallback chain, a truncated (max_tokens) response, output that
    did not validate, a budget pause, or the API being unavailable."""

    ok: bool
    task: str
    lane: str
    model: str | None
    parsed: BaseModel | None
    stop_reason: str | None
    needs_review: bool
    review_reason: str | None
    request_id: str | None


def wrap_untrusted(text: str) -> str:
    """Delimit untrusted text and neutralize any copy of the delimiter inside it."""
    safe = text.replace(f"<{_DELIM}>", f"&lt;{_DELIM}&gt;").replace(
        f"</{_DELIM}>", f"&lt;/{_DELIM}&gt;"
    )
    return f"<{_DELIM}>\n{safe}\n</{_DELIM}>"


def system_blocks(system: str) -> list[dict[str, Any]]:
    """The frozen system prompt as a cached block. Keep nothing volatile here, or
    the cached prefix is invalidated. Short prompts fall below the minimum
    cacheable size and simply will not cache; that is not an error."""
    return [{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}]


def user_content(instructions: str, untrusted: str | None) -> str:
    """Task instructions, with any untrusted article text wrapped as data."""
    if untrusted is None:
        return instructions
    return f"{instructions}\n\n{wrap_untrusted(untrusted)}"


def output_format_for(schema: type[BaseModel]) -> dict[str, Any]:
    """Turn a Pydantic model into an output_config.format value. Reuses the SDK's
    own strict-schema helper so both lanes send the identical schema; falls back
    to a plain json_schema if that internal helper moves in a future SDK."""
    try:
        from anthropic.lib._parse._transform import to_json_output_format

        return to_json_output_format(schema)
    except Exception:  # pragma: no cover - exercised only on SDK layout change
        return {"type": "json_schema", "schema": schema.model_json_schema()}


class Client:
    def __init__(
        self,
        cfg: LLMConfig,
        conn: sqlite3.Connection,
        guard: Guard,
        *,
        anthropic_client: Any | None = None,
    ) -> None:
        self._cfg = cfg
        self._conn = conn
        self._guard = guard
        self._client = anthropic_client

    # ---- the real SDK client is built lazily and never at import time ----

    def _sdk(self) -> Any:
        if self._client is None:
            self._client = build_sdk_client(self._cfg.budget.max_retries)
        return self._client

    def _create(self, **kwargs: Any) -> Any:
        """The one place a fast-lane SDK failure becomes ModelUnavailable."""
        try:
            return self._sdk().messages.create(**kwargs)
        except Exception as exc:  # noqa: BLE001 - re-raised below unless mapped
            unavailable = sdk_unavailable(exc)
            if unavailable is not None:
                raise unavailable from exc
            raise

    # ---- request building ----

    # ---- fast lane ----

    def run(
        self,
        task: str,
        *,
        schema: type[BaseModel],
        system: str,
        instructions: str,
        untrusted: str | None = None,
        item_ref: str = "",
        lane: str = "fast",
    ) -> ModelResult:
        """Run one task. On a budget pause or an unavailable API, the work is
        queued and a non-ok result is returned; the caller carries on."""
        spec = self._cfg.task(task)
        if not self._guard.allows(lane):
            db.enqueue_pending(
                self._conn, task=task, lane=lane, item_ref=item_ref, reason="budget"
            )
            return self._deferred(task, lane, "budget")

        content = user_content(instructions, untrusted)
        sys_blocks = system_blocks(system)
        fmt = output_format_for(schema)
        try:
            return self._call_chain(task, lane, spec, sys_blocks, content, fmt, schema)
        except ModelUnavailable as exc:
            db.enqueue_pending(
                self._conn, task=task, lane=lane, item_ref=item_ref,
                reason="unavailable", payload_json=str(exc),
            )
            return self._deferred(task, lane, "unavailable")

    def _call_chain(
        self,
        task: str,
        lane: str,
        spec: TaskSpec,
        sys_blocks: list[dict[str, Any]],
        content: str,
        fmt: dict[str, Any],
        schema: type[BaseModel],
    ) -> ModelResult:
        model = spec.model
        tried: list[str] = []
        while True:
            resp = self._create(
                model=model,
                max_tokens=spec.max_tokens,
                system=sys_blocks,
                messages=[{"role": "user", "content": content}],
                output_config={"effort": spec.effort, "format": fmt},
                thinking={"type": "adaptive"},
            )
            self._log_response(task, lane, model, resp)
            stop = getattr(resp, "stop_reason", None)
            served = getattr(resp, "model", None) or model
            rid = getattr(resp, "_request_id", None)

            if stop == "refusal":
                tried.append(model)
                nxt = self._cfg.fallback_of(model) if self._cfg.refusal_fallback else None
                if nxt and nxt not in tried:
                    model = nxt
                    continue
                return ModelResult(
                    ok=False, task=task, lane=lane, model=served, parsed=None,
                    stop_reason=stop, needs_review=True, review_reason="refusal", request_id=rid,
                )

            if stop == "max_tokens":
                return ModelResult(
                    ok=False, task=task, lane=lane, model=served, parsed=None,
                    stop_reason=stop, needs_review=True, review_reason="max_tokens", request_id=rid,
                )

            parsed, err = validate_text(resp, schema)
            if err is not None:
                return ModelResult(
                    ok=False, task=task, lane=lane, model=served, parsed=None,
                    stop_reason=stop, needs_review=True, review_reason="invalid_json", request_id=rid,
                )
            return ModelResult(
                ok=True, task=task, lane=lane, model=served, parsed=parsed,
                stop_reason=stop, needs_review=False, review_reason=None, request_id=rid,
            )

    # ---- logging ----

    def _log_response(self, task: str, lane: str, requested_model: str, resp: Any) -> None:
        served = getattr(resp, "model", None) or requested_model
        price_model = served if served in self._cfg.models else requested_model
        tokens = usage.tokens_from_usage(getattr(resp, "usage", None))
        discount = self._cfg.batch_discount if lane == "bulk" else 1.0
        cost = usage.estimate_cost(self._cfg.prices(price_model), tokens, lane_discount=discount)
        usage.log(
            self._conn,
            cycle_start=self._guard.cycle_start(),
            task=task,
            model=served,
            lane=lane,
            tokens=tokens,
            cost_usd=cost,
            stop_reason=getattr(resp, "stop_reason", None),
            request_id=getattr(resp, "_request_id", None),
        )

    def _deferred(self, task: str, lane: str, reason: str) -> ModelResult:
        return ModelResult(
            ok=False, task=task, lane=lane, model=None, parsed=None,
            stop_reason=None, needs_review=False, review_reason=reason, request_id=None,
        )


def validate_text(resp: Any, schema: type[BaseModel]) -> tuple[BaseModel | None, str | None]:
    """Validate the response's text block against the Pydantic schema. Returns
    (model, None) on success or (None, reason) on failure. Shared with the batch
    lane, whose results carry no parsed_output."""
    text = next(
        (b.text for b in getattr(resp, "content", []) if getattr(b, "type", None) == "text"),
        None,
    )
    if text is None:
        return None, "no text block in response"
    try:
        return schema.model_validate_json(text), None
    except Exception as exc:  # noqa: BLE001 - any validation/JSON failure is a review reason
        return None, str(exc)
