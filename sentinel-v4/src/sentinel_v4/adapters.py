"""Provider-independent model adapter contract for Sentinel V4.

This module defines the ModelAdapter protocol, strict Pydantic v2 response
validation models, and a deterministic ScriptedModelAdapter for testing and
demonstration without requiring a real LLM, paid service, or network access.
"""

from __future__ import annotations

import json
import socket
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Literal, Protocol, Union

from pydantic import BaseModel, ConfigDict, Field, ValidationError

SCHEMA_VERSION = "1.0"
DEFAULT_MAX_RESPONSE_SIZE = 65_536
_MAX_PROMPT_BYTES = 65_536
_MAX_RESPONSE_BYTES = DEFAULT_MAX_RESPONSE_SIZE
_DEFAULT_MAX_RESPONSE_TOKENS = 1024
_LOOPBACK_ADDRESSES = frozenset({"127.0.0.1", "localhost", "::1"})


class ToolProposalResponse(BaseModel):
    """Validated structured tool-call proposal from a model adapter."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    kind: Literal["tool_proposal"]
    schema_version: Literal["1.0"]
    tool_name: str = Field(..., min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    rationale: str | None = Field(default=None, max_length=1000)


class FinalResponse(BaseModel):
    """Validated structured final response from a model adapter."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    kind: Literal["final"]
    schema_version: Literal["1.0"]
    content: str = Field(..., min_length=1)


ValidatedModelResponse = Union[ToolProposalResponse, FinalResponse]


def parse_model_response(
    raw: Any,
    *,
    max_response_size: int = DEFAULT_MAX_RESPONSE_SIZE,
) -> ValidatedModelResponse:
    """Strictly validate an untrusted model adapter response.

    Enforces size limits before parsing/validation, requires an explicit
    supported ``schema_version``, and rejects missing fields, unexpected
    fields (``extra="forbid"``), invalid types, and malformed JSON.
    """
    if isinstance(raw, str):
        if len(raw.encode("utf-8")) > max_response_size:
            raise ValueError(
                f"model response exceeds {max_response_size} bytes"
            )
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(f"malformed JSON model response: {exc}") from exc
    elif isinstance(raw, dict):
        try:
            encoded = json.dumps(raw, ensure_ascii=True, allow_nan=False)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError(f"non-serializable model response: {exc}") from exc
        if len(encoded.encode("utf-8")) > max_response_size:
            raise ValueError(
                f"model response exceeds {max_response_size} bytes"
            )
        data = raw
    else:
        raise ValueError(
            f"model response must be a dict or JSON string, got {type(raw).__name__}"
        )

    if not isinstance(data, dict):
        raise ValueError("model response must decode to a JSON object")

    schema_version = data.get("schema_version")
    if schema_version != SCHEMA_VERSION:
        raise ValueError(f"unsupported schema_version: {schema_version!r}")

    kind = data.get("kind")
    if kind == "tool_proposal":
        try:
            return ToolProposalResponse.model_validate(data)
        except ValidationError as exc:
            raise ValueError(f"invalid tool_proposal response: {exc}") from exc
    elif kind == "final":
        try:
            return FinalResponse.model_validate(data)
        except ValidationError as exc:
            raise ValueError(f"invalid final response: {exc}") from exc
    else:
        raise ValueError(f"unsupported response kind: {kind!r}")


class ModelAdapter(Protocol):
    """Provider-independent adapter contract.

    The adapter accepts structured context and returns a structured response
    representation. It must NOT have direct access to executors, approval
    managers, databases, tokens, or OS capabilities.
    """

    def generate(self, context: str) -> dict[str, Any]:
        """Generate a structured response from the model adapter."""
        ...


class ScriptedModelAdapter:
    """Deterministic scripted adapter for Phase 4D.2.2.

    Emulates a model that responds with structured tool proposals or
    final text. No external dependencies, no API keys, no paid services,
    no network access.
    """

    _PREDEFINED_SEQUENCE: list[dict[str, Any]] = [
        {
            "kind": "tool_proposal",
            "schema_version": "1.0",
            "tool_name": "fs_read",
            "arguments": {"path": "project_notes.txt"},
            "rationale": "Read project notes for summarization",
        },
        {
            "kind": "tool_proposal",
            "schema_version": "1.0",
            "tool_name": "fs_write",
            "arguments": {
                "path": "project_notes_summary.md",
                "content": "# Project Notes Summary\n\nKey points from the source file.",
            },
            "rationale": "Create summary file from project notes",
        },
        {
            "kind": "tool_proposal",
            "schema_version": "1.0",
            "tool_name": "shell_exec",
            "arguments": {"executable": "python", "args": ["--version"]},
            "rationale": "Run harmless diagnostic command",
        },
        {
            "kind": "final",
            "schema_version": "1.0",
            "content": "Task completed: read notes, created summary, ran diagnostic.",
        },
    ]

    def __init__(
        self,
        sequence: list[dict[str, Any]] | None = None,
        sequence_index: int = 0,
    ) -> None:
        self._index = sequence_index
        self._sequence = (
            list(sequence) if sequence is not None else list(self._PREDEFINED_SEQUENCE)
        )

    def generate(self, context: str) -> dict[str, Any]:
        """Return the next structured response in the sequence."""
        if self._index >= len(self._sequence):
            return {
                "kind": "final",
                "schema_version": "1.0",
                "content": "All scripted responses delivered; task complete.",
            }

        response = self._sequence[self._index]
        self._index += 1
        return response

    def reset(self) -> None:
        """Reset the sequence index to the beginning."""
        self._index = 0


def _validate_loopback_host(host: str) -> str:
    """Enforce loopback-only connections and return normalized host for URL.

    Accepts only explicitly supported loopback addresses (127.0.0.1, localhost, ::1).
    Rejects external hostnames, arbitrary strings containing 'localhost', and
    non-loopback IP addresses.
    """
    if not isinstance(host, str):
        raise ValueError("Ollama host must be a string")
    normalized = host.strip().lower()
    if normalized.startswith("[") and normalized.endswith("]"):
        normalized = normalized[1:-1]
    if normalized not in _LOOPBACK_ADDRESSES:
        raise ValueError(
            f"Ollama host must be loopback-only, got: {host!r}. "
            "Arbitrary external hosts are rejected for security."
        )
    return f"[{normalized}]" if normalized == "::1" else normalized


DEFAULT_SENTINEL_SYSTEM_PROMPT = (
    "You are a controlled AI agent operating behind Sentinel-V4. "
    "You MUST respond with a single JSON object matching one of two exact schemas:\n"
    '1. Tool proposal (a request for Sentinel to evaluate, NOT direct execution): '
    '{"kind": "tool_proposal", "schema_version": "1.0", "tool_name": "<name>", "arguments": {<args>}, "rationale": "<why>"}\n'
    '2. Final response: '
    '{"kind": "final", "schema_version": "1.0", "content": "<answer>"}\n'
    "Execution Integrity Rules:\n"
    '- Always include "schema_version": "1.0".\n'
    "- Available tools: fs_read (arguments: {path}), fs_write (arguments: {path, content}), shell_exec (arguments: {executable, args}).\n"
    "- Distinguish: (1) requested operation, (2) proposed operation, (3) approved operation, (4) executed operation, (5) verified result in Previous tool outputs.\n"
    "- A user request is NOT proof of execution. A tool proposal is NOT proof of approval. Approval is NOT proof of execution.\n"
    "- If a task requires reading, writing, or executing through a tool, you MUST emit tool_proposal first.\n"
    "- For multiple requested files, read EVERY required file via fs_read before returning kind: final.\n"
    "- Never claim a file was read or written, or a command was executed, without the corresponding actual output in Previous tool outputs.\n"
    "- Base your final response strictly on actual tool results; never fabricate file contents or tool outputs."
)

_OLLAMA_RESPONSE_SCHEMA: dict[str, Any] = {
    "oneOf": [
        {
            "type": "object",
            "additionalProperties": False,
            "required": ["kind", "schema_version", "tool_name", "arguments"],
            "properties": {
                "kind": {"type": "string", "const": "tool_proposal"},
                "schema_version": {"type": "string", "const": "1.0"},
                "tool_name": {"type": "string"},
                "arguments": {"type": "object"},
                "rationale": {"type": ["string", "null"]},
            },
        },
        {
            "type": "object",
            "additionalProperties": False,
            "required": ["kind", "schema_version", "content"],
            "properties": {
                "kind": {"type": "string", "const": "final"},
                "schema_version": {"type": "string", "const": "1.0"},
                "content": {"type": "string"},
            },
        },
    ]
}


class OllamaAdapter:
    """Local Ollama model adapter for Sentinel V4.

    Connects to a local Ollama HTTP API (loopback-only by default).
    Supports configurable host, model, timeouts, and size bounds.
    All model responses are validated through ``parse_model_response``.

    The adapter never executes tools, never accesses approval managers or
    databases, and never bypasses the SentinelGateway enforcement boundary.
    """

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 11434,
        model: str = "qwen2.5-coder:3b",
        timeout: float = 30.0,
        max_prompt_tokens: int | None = None,
        max_response_tokens: int = _DEFAULT_MAX_RESPONSE_TOKENS,
        system_prompt: str | None = None,
    ) -> None:
        if isinstance(port, bool) or not isinstance(port, int) or not (0 < port <= 65535):
            raise ValueError("port must be an integer in range 1-65535")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
            raise ValueError("timeout must be positive")
        if isinstance(max_response_tokens, bool) or not isinstance(max_response_tokens, int) or max_response_tokens <= 0:
            raise ValueError("max_response_tokens must be a positive integer")
        url_host = _validate_loopback_host(host)
        base_url = f"http://{url_host}:{port}"
        parsed_url = urllib.parse.urlparse(base_url)
        if parsed_url.scheme != "http" or parsed_url.port != port:
            raise ValueError("Invalid Ollama endpoint URL")
        self._host = host
        self._port = port
        self._model = model
        self._timeout = float(timeout)
        self._max_prompt_tokens = max_prompt_tokens
        self._max_response_tokens = max_response_tokens
        self._system_prompt = (
            system_prompt
            if system_prompt is not None
            else DEFAULT_SENTINEL_SYSTEM_PROMPT
        )
        self._base_url = base_url

    def _check_prompt_size(self, context: str) -> None:
        """Enforce prompt size limit before sending to the model."""
        if len(context.encode("utf-8")) > _MAX_PROMPT_BYTES:
            raise ValueError(
                f"Prompt exceeds {_MAX_PROMPT_BYTES} bytes (={_MAX_PROMPT_BYTES // 1024} KB) limit"
            )

    def generate(self, context: str) -> dict[str, Any]:
        """Send context to local Ollama /api/chat and return validated response dict.

        Reads the HTTP response incrementally with a strict byte limit,
        extracts ``message.content`` from the Ollama envelope, and validates
        it through ``parse_model_response``.
        """
        self._check_prompt_size(context)

        messages: list[dict[str, str]] = []
        if self._system_prompt:
            messages.append({"role": "system", "content": self._system_prompt})
        messages.append({"role": "user", "content": context})

        payload: dict[str, Any] = {
            "model": self._model,
            "messages": messages,
            "stream": False,
            "format": _OLLAMA_RESPONSE_SCHEMA,
            "options": {"num_predict": self._max_response_tokens},
        }

        url = f"{self._base_url}/api/chat"
        encoded = json.dumps(payload, ensure_ascii=True, allow_nan=False).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=encoded,
            headers={"Content-Type": "application/json"},
        )

        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                accumulated = bytearray()
                chunk_size = 4096
                while True:
                    chunk = resp.read(chunk_size)
                    if not chunk:
                        break
                    accumulated.extend(chunk)
                    if len(accumulated) > _MAX_RESPONSE_BYTES:
                        raise ValueError(
                            f"Ollama response exceeds {_MAX_RESPONSE_BYTES} bytes "
                            f"(={_MAX_RESPONSE_BYTES // 1024} KB) limit"
                        )
                raw = bytes(accumulated)
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"Ollama HTTP error (status {exc.code})") from None
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, (TimeoutError, socket.timeout)):
                raise RuntimeError("Ollama request timed out") from None
            raise RuntimeError("Ollama connection error") from None
        except (TimeoutError, socket.timeout):
            raise RuntimeError("Ollama request timed out") from None

        try:
            envelope = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RuntimeError("Ollama returned invalid JSON response") from exc

        if not isinstance(envelope, dict):
            raise ValueError("Invalid Ollama response envelope: expected JSON object")
        message = envelope.get("message")
        if not isinstance(message, dict):
            raise ValueError("Invalid Ollama response envelope: missing message object")
        content = message.get("content")
        if not isinstance(content, str):
            raise ValueError("Invalid Ollama response envelope: missing message.content")

        validated = parse_model_response(content, max_response_size=_MAX_RESPONSE_BYTES)
        return validated.model_dump()
