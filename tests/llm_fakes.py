"""Duck-typed fakes for the Anthropic client used in offline tests.

anthropic 2.x runs on httpx2, so httpx.MockTransport does not intercept it;
inject one of these instead. Not a test module (no test_ prefix), so pytest
does not collect it.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, Callable


def response(
    *,
    stop_reason: str = "end_turn",
    text: str | None = "{}",
    model: str = "claude-haiku-5-5",
    input_tokens: int = 10,
    output_tokens: int = 5,
    cache_write: int = 0,
    cache_read: int = 0,
    request_id: str | None = "req_test",
) -> SimpleNamespace:
    content = [] if text is None else [SimpleNamespace(type="text", text=text)]
    usage = SimpleNamespace(
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        cache_creation_input_tokens=cache_write,
        cache_read_input_tokens=cache_read,
    )
    return SimpleNamespace(
        stop_reason=stop_reason, content=content, model=model, usage=usage, _request_id=request_id
    )


class FakeMessages:
    def __init__(self, script: list[Any], batches: "FakeBatches") -> None:
        # Each create() consumes the next item: a response, an Exception to raise,
        # or a callable(kwargs) -> response.
        self._script = list(script)
        self.calls: list[dict[str, Any]] = []
        self.batches = batches

    def create(self, **kwargs: Any) -> Any:
        self.calls.append(kwargs)
        item = self._script.pop(0)
        if isinstance(item, Exception):
            raise item
        if callable(item):
            return item(kwargs)
        return item


class FakeBatch:
    def __init__(self, batch_id: str) -> None:
        self.id = batch_id
        self.processing_status = "in_progress"


class FakeBatchResult:
    def __init__(self, custom_id: str, result: Any) -> None:
        self.custom_id = custom_id
        self.result = result


class FakeBatches:
    def __init__(self, results_by_id: dict[str, list[Any]] | None = None) -> None:
        self.created: list[list[dict[str, Any]]] = []
        self._results = results_by_id or {}
        self._status: dict[str, str] = {}
        self._next = 0
        # Set any of these to an exception instance to make that call raise.
        self.raise_on_create: Exception | None = None
        self.raise_on_retrieve: Exception | None = None
        self.raise_on_results: Exception | None = None

    def create(self, *, requests: list[dict[str, Any]], **kwargs: Any) -> FakeBatch:
        if self.raise_on_create is not None:
            raise self.raise_on_create
        self._next += 1
        bid = f"msgbatch_{self._next:04d}"
        self.created.append(requests)
        self._status[bid] = "ended"  # pretend it finishes immediately
        return FakeBatch(bid)

    def set_results(self, batch_id: str, results: list[Any]) -> None:
        self._results[batch_id] = results

    def retrieve(self, batch_id: str) -> FakeBatch:
        if self.raise_on_retrieve is not None:
            raise self.raise_on_retrieve
        b = FakeBatch(batch_id)
        b.processing_status = self._status.get(batch_id, "ended")
        return b

    def results(self, batch_id: str) -> list[Any]:
        if self.raise_on_results is not None:
            raise self.raise_on_results
        return self._results.get(batch_id, [])


class FakeAnthropic:
    def __init__(
        self,
        script: list[Any] | None = None,
        *,
        batch_results: dict[str, list[Any]] | None = None,
    ) -> None:
        self.messages = FakeMessages(script or [], FakeBatches(batch_results))


def make_batch_result(custom_id: str, *, kind: str = "succeeded", text: str = "{}") -> FakeBatchResult:
    """Shape a batch result like the SDK's: result.type plus, on success, a
    message with content blocks."""
    if kind == "succeeded":
        msg = SimpleNamespace(
            content=[SimpleNamespace(type="text", text=text)],
            stop_reason="end_turn",
            model="claude-sonnet-5-5",
            usage=SimpleNamespace(
                input_tokens=100, output_tokens=50,
                cache_creation_input_tokens=0, cache_read_input_tokens=0,
            ),
            _request_id=f"req_{custom_id}",
        )
        return FakeBatchResult(custom_id, SimpleNamespace(type="succeeded", message=msg))
    return FakeBatchResult(custom_id, SimpleNamespace(type=kind, message=None))


class StubGuard:
    """A budget guard stand-in for client tests."""

    def __init__(self, allow: bool = True, cycle: str = "2026-11-23T00:00:00+00:00") -> None:
        self._allow = allow
        self._cycle = cycle

    def allows(self, lane: str) -> bool:
        return self._allow

    def cycle_start(self) -> str:
        return self._cycle
