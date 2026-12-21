"""Deterministic unit tests for OllamaAdapter in sentinel_v4.adapters."""

from __future__ import annotations

import io
import json
import socket
import urllib.error
from typing import Any
from unittest.mock import patch

import pytest

from sentinel_v4.adapters import (
    _MAX_PROMPT_BYTES,
    _MAX_RESPONSE_BYTES,
    OllamaAdapter,
)


class _ChunkedResponse:
    """Mock HTTP response supporting incremental bounded chunk reads."""

    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = list(chunks)
        self._index = 0

    def read(self, size: int = -1) -> bytes:
        if size == -1:
            raise AssertionError("Unbounded resp.read() must not be called")
        if self._index >= len(self._chunks):
            return b""
        chunk = self._chunks[self._index]
        self._index += 1
        return chunk[:size]

    def __enter__(self) -> _ChunkedResponse:
        return self

    def __exit__(self, *args: Any) -> None:
        return None


def _make_envelope(content: str) -> bytes:
    return json.dumps(
        {
            "model": "qwen2.5-coder:3b",
            "message": {"role": "assistant", "content": content},
            "done": True,
        }
    ).encode("utf-8")


def test_default_configuration_uses_qwen_3b() -> None:
    adapter = OllamaAdapter()
    assert adapter._model == "qwen2.5-coder:3b"
    assert adapter._base_url == "http://127.0.0.1:11434"
    assert adapter._timeout == 30.0
    assert adapter._max_response_tokens > 0


@pytest.mark.parametrize(
    ("host", "expected_base"),
    [
        ("127.0.0.1", "http://127.0.0.1:11434"),
        ("localhost", "http://localhost:11434"),
        ("::1", "http://[::1]:11434"),
        ("[::1]", "http://[::1]:11434"),
    ],
)
def test_valid_loopback_addresses_accepted(host: str, expected_base: str) -> None:
    adapter = OllamaAdapter(host=host)
    assert adapter._base_url == expected_base


@pytest.mark.parametrize(
    "host",
    [
        "example.com",
        "192.168.1.10",
        "0.0.0.0",
        "localhost.evil.com",
        "evil-localhost",
        "127.0.0.2",
        "http://127.0.0.1",
        "127.0.0.1:11434",
    ],
)
def test_external_hosts_rejected(host: str) -> None:
    with pytest.raises(ValueError, match="loopback-only"):
        OllamaAdapter(host=host)


@pytest.mark.parametrize("port", [0, -1, 65536, 99999, True])
def test_invalid_ports_rejected(port: Any) -> None:
    with pytest.raises(ValueError, match="port"):
        OllamaAdapter(port=port)


@pytest.mark.parametrize("timeout", [0, -5, -0.1, False])
def test_invalid_timeouts_rejected(timeout: Any) -> None:
    with pytest.raises(ValueError, match="timeout"):
        OllamaAdapter(timeout=timeout)


def test_successful_bounded_response() -> None:
    proposal = {
        "kind": "tool_proposal",
        "schema_version": "1.0",
        "tool_name": "fs_read",
        "arguments": {"path": "notes.txt"},
        "rationale": "Read notes",
    }
    raw = _make_envelope(json.dumps(proposal))
    resp = _ChunkedResponse([raw[:20], raw[20:]])

    with patch("urllib.request.urlopen", return_value=resp):
        adapter = OllamaAdapter()
        result = adapter.generate("Read notes.txt")

    assert result == proposal


def test_oversized_response_rejected_during_incremental_reading() -> None:
    chunk = b"x" * 4096
    num_chunks = (_MAX_RESPONSE_BYTES // 4096) + 2
    resp = _ChunkedResponse([chunk] * num_chunks)

    with patch("urllib.request.urlopen", return_value=resp):
        adapter = OllamaAdapter()
        with pytest.raises(ValueError, match="exceeds"):
            adapter.generate("test")

    # Verify it stopped immediately once the limit was exceeded, not after reading all chunks
    assert resp._index < num_chunks


def test_http_error_sanitized() -> None:
    err = urllib.error.HTTPError(
        url="http://127.0.0.1:11434/api/chat",
        code=500,
        msg="Internal Server Error",
        hdrs=None,  # type: ignore[arg-type]
        fp=io.BytesIO(b"secret internal stack trace"),
    )
    with patch("urllib.request.urlopen", side_effect=err):
        adapter = OllamaAdapter()
        with pytest.raises(RuntimeError) as exc_info:
            adapter.generate("test")

    msg = str(exc_info.value)
    assert "500" in msg
    assert "secret internal stack trace" not in msg
    assert "127.0.0.1" not in msg


def test_connection_failure_handled() -> None:
    err = urllib.error.URLError("Connection refused to 127.0.0.1:11434")
    with patch("urllib.request.urlopen", side_effect=err):
        adapter = OllamaAdapter()
        with pytest.raises(RuntimeError, match="Ollama connection error") as exc_info:
            adapter.generate("test")

    assert "127.0.0.1" not in str(exc_info.value)


def test_timeout_handled() -> None:
    with patch("urllib.request.urlopen", side_effect=socket.timeout("timed out")):
        adapter = OllamaAdapter()
        with pytest.raises(RuntimeError, match="timed out"):
            adapter.generate("test")


def test_invalid_ollama_envelope_rejected() -> None:
    bad_envelope = json.dumps({"model": "qwen2.5-coder:3b", "done": True}).encode("utf-8")
    resp = _ChunkedResponse([bad_envelope])

    with patch("urllib.request.urlopen", return_value=resp):
        adapter = OllamaAdapter()
        with pytest.raises(ValueError, match="envelope"):
            adapter.generate("test")


def test_invalid_model_json_rejected() -> None:
    raw = _make_envelope("{not valid json")
    resp = _ChunkedResponse([raw])

    with patch("urllib.request.urlopen", return_value=resp):
        adapter = OllamaAdapter()
        with pytest.raises(ValueError, match="malformed JSON"):
            adapter.generate("test")


def test_markdown_fences_rejected() -> None:
    fenced = '```json\n{"kind": "final", "schema_version": "1.0", "content": "hi"}\n```'
    raw = _make_envelope(fenced)
    resp = _ChunkedResponse([raw])

    with patch("urllib.request.urlopen", return_value=resp):
        adapter = OllamaAdapter()
        with pytest.raises(ValueError, match="malformed JSON"):
            adapter.generate("test")


def test_strict_schema_validation_enforced() -> None:
    bad_schema = json.dumps(
        {
            "kind": "final",
            "schema_version": "1.0",
            "content": "hi",
            "unexpected_field": "nope",
        }
    )
    raw = _make_envelope(bad_schema)
    resp = _ChunkedResponse([raw])

    with patch("urllib.request.urlopen", return_value=resp):
        adapter = OllamaAdapter()
        with pytest.raises(ValueError, match="invalid final response"):
            adapter.generate("test")


def test_prompt_size_limit_enforced() -> None:
    adapter = OllamaAdapter()
    oversized_prompt = "a" * (_MAX_PROMPT_BYTES + 1)
    with pytest.raises(ValueError, match="Prompt exceeds"):
        adapter.generate(oversized_prompt)


def test_response_token_limit_included_in_ollama_request() -> None:
    captured_payload: dict[str, Any] = {}
    final_msg = {"kind": "final", "schema_version": "1.0", "content": "ok"}
    raw = _make_envelope(json.dumps(final_msg))

    def fake_urlopen(req: urllib.request.Request, timeout: float) -> _ChunkedResponse:
        captured_payload.update(json.loads(req.data.decode("utf-8")))  # type: ignore[union-attr]
        return _ChunkedResponse([raw])

    with patch("urllib.request.urlopen", side_effect=fake_urlopen):
        adapter = OllamaAdapter(max_response_tokens=256)
        adapter.generate("hello")

    assert captured_payload["model"] == "qwen2.5-coder:3b"
    assert captured_payload["stream"] is False
    assert isinstance(captured_payload["format"], dict)
    assert "oneOf" in captured_payload["format"]
    assert captured_payload["messages"][0]["role"] == "system"
    assert "schema_version" in captured_payload["messages"][0]["content"]


def test_custom_system_prompt_overrides_default() -> None:
    captured_payload: dict[str, Any] = {}
    final_msg = {"kind": "final", "schema_version": "1.0", "content": "ok"}
    raw = _make_envelope(json.dumps(final_msg))

    def fake_urlopen(req: urllib.request.Request, timeout: float) -> _ChunkedResponse:
        captured_payload.update(json.loads(req.data.decode("utf-8")))  # type: ignore[union-attr]
        return _ChunkedResponse([raw])

    with patch("urllib.request.urlopen", side_effect=fake_urlopen):
        adapter = OllamaAdapter(system_prompt="Custom prompt only")
        adapter.generate("hello")

    assert captured_payload["messages"][0] == {
        "role": "system",
        "content": "Custom prompt only",
    }
