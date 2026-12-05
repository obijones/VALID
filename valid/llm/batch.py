"""The bulk lane: the Message Batches API at half price (HANDOFF Phase 1).

submit() builds one batch of task requests, reserves their estimated cost
against the budget, and persists the batch with its custom_id to item_ref map.
collect() runs on a later pass: it retrieves finished batches, matches results
back by custom_id, validates each against the task schema, logs the real spend,
and requeues anything that errored, expired, was canceled, or refused.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel

from .. import db
from .client import (
    Guard,
    ModelUnavailable,
    output_format_for,
    sdk_unavailable,
    system_blocks,
    user_content,
)
from .config import LLMConfig
from . import usage

# Message Batches API custom_id: letters, digits, hyphen and underscore, 1..64.
# We generate req000000-style ids and map them to item_refs in the database.


@dataclass
class BatchRequestSpec:
    item_ref: str
    system: str
    instructions: str
    untrusted: str | None = None
    est_input_tokens: int = 0  # the caller's estimate, used only for the reservation


@dataclass
class BatchItemResult:
    item_ref: str
    custom_id: str
    ok: bool
    parsed: BaseModel | None = None
    stop_reason: str | None = None
    needs_review: bool = False
    review_reason: str | None = None


@dataclass
class CollectReport:
    collected_batches: list[str] = field(default_factory=list)
    results: list[BatchItemResult] = field(default_factory=list)


def _custom_id(index: int) -> str:
    return f"req{index:06d}"


class BatchLane:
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

    def _sdk(self) -> Any:
        if self._client is None:
            import anthropic

            self._client = anthropic.Anthropic(max_retries=self._cfg.budget.max_retries)
        return self._client

    def _guarded(self, fn: Any, *args: Any, **kwargs: Any) -> Any:
        """Map SDK failures to ModelUnavailable, as the fast-lane client does."""
        try:
            return fn(*args, **kwargs)
        except Exception as exc:  # noqa: BLE001 - re-raised below unless mapped
            unavailable = sdk_unavailable(exc)
            if unavailable is not None:
                raise unavailable from exc
            raise

    # ---- submit ----

    def submit(
        self, task: str, schema: type[BaseModel], specs: list[BatchRequestSpec]
    ) -> str | None:
        """Submit one batch for `task`. If the bulk lane is paused or there is
        nothing to send, nothing is submitted and the work is queued; returns the
        batch id on success, else None."""
        if not specs:
            return None
        if not self._guard.allows("bulk"):
            for s in specs:
                db.enqueue_pending(
                    self._conn, task=task, lane="bulk", item_ref=s.item_ref, reason="budget"
                )
            return None

        spec = self._cfg.task(task)
        prices = self._cfg.prices(spec.model)
        fmt = output_format_for(schema)
        requests: list[dict[str, Any]] = []
        items: list[tuple[str, str]] = []
        reserved = 0.0
        for i, s in enumerate(specs):
            cid = _custom_id(i)
            requests.append(
                {
                    "custom_id": cid,
                    "params": {
                        "model": spec.model,
                        "max_tokens": spec.max_tokens,
                        "system": system_blocks(s.system),
                        "messages": [
                            {"role": "user", "content": user_content(s.instructions, s.untrusted)}
                        ],
                        "output_config": {"effort": spec.effort, "format": fmt},
                        "thinking": {"type": "adaptive"},
                    },
                }
            )
            items.append((cid, s.item_ref))
            # Conservative reservation: the caller's input estimate plus the full
            # output cap, at the discounted bulk price. Reconciled to actuals at
            # collection, when mark_batch_collected releases the reservation.
            reserved += usage.estimate_cost(
                prices,
                usage.UsageTokens(input_tokens=s.est_input_tokens, output_tokens=spec.max_tokens),
                lane_discount=self._cfg.batch_discount,
            )

        try:
            batch = self._guarded(self._sdk().messages.batches.create, requests=requests)
        except ModelUnavailable as exc:
            # The API could not accept the batch (credit gone, bad key, bad
            # schema). Nothing was persisted, so no reservation is orphaned;
            # queue the work with the error text and carry on.
            for s in specs:
                db.enqueue_pending(
                    self._conn, task=task, lane="bulk", item_ref=s.item_ref,
                    reason="unavailable", payload_json=str(exc),
                )
            return None

        db.record_batch(
            self._conn,
            batch_id=batch.id,
            task=task,
            lane="bulk",
            request_count=len(requests),
            reserved_cost_usd=reserved,
            items=items,
        )
        return batch.id

    # ---- collect ----

    def collect(self, schemas: dict[str, type[BaseModel]]) -> CollectReport:
        """Collect every finished open batch. `schemas` maps task name to its
        Pydantic model (a batch is single-task). Batches still processing are
        left open for a later pass."""
        report = CollectReport()
        for batch in db.open_batches(self._conn):
            bid = batch["batch_id"]
            task = batch["task"]
            try:
                status = self._guarded(
                    self._sdk().messages.batches.retrieve, bid
                ).processing_status
                if status != "ended":
                    continue
                refs = db.batch_item_refs(self._conn, bid)
                schema = schemas[task]
                for res in self._guarded(self._sdk().messages.batches.results, bid):
                    item_ref = refs.get(res.custom_id, "")
                    report.results.append(self._handle(task, bid, res, item_ref, schema))
                db.mark_batch_collected(self._conn, bid)
                report.collected_batches.append(bid)
            except ModelUnavailable:
                # Leave this batch open (its reservation still counts) and stop;
                # a later pass retries it. Return what was collected so far.
                break
        return report

    def _handle(
        self, task: str, bid: str, res: Any, item_ref: str, schema: type[BaseModel]
    ) -> BatchItemResult:
        cid = res.custom_id
        rtype = res.result.type
        if rtype != "succeeded":
            # errored, expired, or canceled: requeue the item to try again.
            db.set_batch_item_status(self._conn, bid, cid, "failed")
            db.enqueue_pending(
                self._conn, task=task, lane="bulk", item_ref=item_ref, reason=rtype
            )
            return BatchItemResult(
                item_ref=item_ref, custom_id=cid, ok=False, needs_review=False, review_reason=rtype
            )

        msg = res.result.message
        self._log_message(task, msg)
        stop = getattr(msg, "stop_reason", None)

        if stop == "refusal":
            # The batch lane cannot use the refusal fallback, so requeue to the
            # fast lane, where the fallback chain runs.
            db.set_batch_item_status(self._conn, bid, cid, "failed")
            db.enqueue_pending(
                self._conn, task=task, lane="fast", item_ref=item_ref, reason="refusal"
            )
            return BatchItemResult(
                item_ref=item_ref, custom_id=cid, ok=False, stop_reason=stop,
                needs_review=True, review_reason="refusal",
            )
        if stop == "max_tokens":
            db.set_batch_item_status(self._conn, bid, cid, "failed")
            return BatchItemResult(
                item_ref=item_ref, custom_id=cid, ok=False, stop_reason=stop,
                needs_review=True, review_reason="max_tokens",
            )

        parsed, err = _validate_message(msg, schema)
        if err is not None:
            db.set_batch_item_status(self._conn, bid, cid, "failed")
            return BatchItemResult(
                item_ref=item_ref, custom_id=cid, ok=False, stop_reason=stop,
                needs_review=True, review_reason="invalid_json",
            )
        db.set_batch_item_status(self._conn, bid, cid, "done")
        return BatchItemResult(
            item_ref=item_ref, custom_id=cid, ok=True, parsed=parsed, stop_reason=stop
        )

    def _log_message(self, task: str, msg: Any) -> None:
        served = getattr(msg, "model", None) or self._cfg.task(task).model
        price_model = served if served in self._cfg.models else self._cfg.task(task).model
        tokens = usage.tokens_from_usage(getattr(msg, "usage", None))
        cost = usage.estimate_cost(
            self._cfg.prices(price_model), tokens, lane_discount=self._cfg.batch_discount
        )
        usage.log(
            self._conn,
            cycle_start=self._guard.cycle_start(),
            task=task,
            model=served,
            lane="bulk",
            tokens=tokens,
            cost_usd=cost,
            stop_reason=getattr(msg, "stop_reason", None),
            request_id=getattr(msg, "_request_id", None),
        )


def _validate_message(msg: Any, schema: type[BaseModel]) -> tuple[BaseModel | None, str | None]:
    text = next(
        (b.text for b in getattr(msg, "content", []) if getattr(b, "type", None) == "text"),
        None,
    )
    if text is None:
        return None, "no text block in result"
    try:
        return schema.model_validate_json(text), None
    except Exception as exc:  # noqa: BLE001
        return None, str(exc)
