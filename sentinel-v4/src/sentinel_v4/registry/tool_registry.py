"""Deterministic tool registry and strict argument schema validation."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from sentinel_v4.models import RiskLevel, SandboxProfile, ToolDefinition

ArgumentValidatorFn = Callable[[dict[str, Any]], tuple[bool, str | None]]


def _validate_fs_read_args(arguments: dict[str, Any]) -> tuple[bool, str | None]:
    if set(arguments.keys()) != {"path"}:
        return False, "fs_read requires exactly {'path'}"
    path = arguments.get("path")
    if not isinstance(path, str) or not path.strip():
        return False, "path must be a non-empty string"
    return True, None


def _validate_fs_write_args(arguments: dict[str, Any]) -> tuple[bool, str | None]:
    allowed = {"path", "content"}
    if set(arguments.keys()) != allowed:
        return False, "fs_write requires exactly {'path', 'content'}"
    if not isinstance(arguments.get("path"), str) or not arguments["path"].strip():
        return False, "path must be a non-empty string"
    if not isinstance(arguments.get("content"), str):
        return False, "content must be a string"
    return True, None


def _validate_fs_delete_args(arguments: dict[str, Any]) -> tuple[bool, str | None]:
    if set(arguments.keys()) != {"path"}:
        return False, "fs_delete requires exactly {'path'}"
    path = arguments.get("path")
    if not isinstance(path, str) or not path.strip():
        return False, "path must be a non-empty string"
    return True, None


def _validate_shell_exec_args(arguments: dict[str, Any]) -> tuple[bool, str | None]:
    allowed = {"executable", "args"}
    if set(arguments.keys()) != allowed:
        return False, "shell_exec requires exactly {'executable', 'args'}"
    exe = arguments.get("executable")
    args = arguments.get("args")
    if not isinstance(exe, str) or not exe.strip():
        return False, "executable must be a non-empty string"
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        return False, "args must be a list of strings"
    return True, None


class InMemoryToolRegistry:
    """Explicit, fail-closed registry of approved tools."""

    def __init__(self) -> None:
        self._tools: dict[str, ToolDefinition] = {}
        self._validators: dict[str, ArgumentValidatorFn] = {}

    def register(
        self,
        tool_def: ToolDefinition,
        validator: ArgumentValidatorFn | None = None,
    ) -> None:
        """Register a tool explicitly. Rejects duplicate tool names."""
        if not isinstance(tool_def, ToolDefinition):
            raise TypeError("tool_def must be a ToolDefinition")
        if tool_def.name in self._tools:
            raise ValueError(f"Tool '{tool_def.name}' is already registered")
        self._tools[tool_def.name] = tool_def.model_copy(deep=True)
        if validator is not None:
            self._validators[tool_def.name] = validator

    def get(self, tool_name: str) -> ToolDefinition | None:
        """Return a defensive copy of the tool definition if registered, otherwise None."""
        tool_def = self._tools.get(tool_name)
        return tool_def.model_copy(deep=True) if tool_def is not None else None

    def list_tools(self) -> list[ToolDefinition]:
        """Return defensive copies of all registered tool definitions."""
        return [tool_def.model_copy(deep=True) for tool_def in self._tools.values()]

    def validate_arguments(
        self,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> tuple[bool, str | None]:
        """Validate arguments against the registered tool's schema."""
        tool_def = self.get(tool_name)
        if tool_def is None:
            return False, f"Unknown tool: {tool_name}"
        if not isinstance(arguments, dict):
            return False, "Tool arguments must be a dictionary"

        validator = self._validators.get(tool_name)
        if validator is not None:
            return validator(arguments)

        # Fallback schema check from ToolDefinition.parameter_schema
        required = set(tool_def.parameter_schema.get("required", []))
        properties = set(tool_def.parameter_schema.get("properties", {}).keys())
        supplied = set(arguments.keys())
        if required - supplied:
            return False, f"Missing required arguments: {sorted(required - supplied)}"
        if properties and (supplied - properties):
            return False, f"Unexpected arguments: {sorted(supplied - properties)}"
        return True, None


def create_default_registry() -> InMemoryToolRegistry:
    """Create the default V4 tool registry for Phase 1B."""
    registry = InMemoryToolRegistry()

    registry.register(
        ToolDefinition(
            name="fs_read",
            description="Read a UTF-8 text file strictly inside the authorized workspace.",
            category="filesystem",
            default_risk=RiskLevel.LOW,
            required_sandbox=SandboxProfile.NONE,
            allowed_roles=frozenset({"developer", "operator", "admin"}),
            parameter_schema={
                "required": ["path"],
                "properties": {"path": {"type": "string"}},
            },
        ),
        validator=_validate_fs_read_args,
    )

    registry.register(
        ToolDefinition(
            name="fs_write",
            description="Write or update a file strictly inside the authorized workspace.",
            category="filesystem",
            default_risk=RiskLevel.MEDIUM,
            required_sandbox=SandboxProfile.NONE,
            allowed_roles=frozenset({"developer", "admin"}),
            parameter_schema={
                "required": ["path", "content"],
                "properties": {
                    "path": {"type": "string"},
                    "content": {"type": "string"},
                },
            },
        ),
        validator=_validate_fs_write_args,
    )

    registry.register(
        ToolDefinition(
            name="fs_delete",
            description="Delete a file strictly inside the authorized workspace.",
            category="filesystem",
            default_risk=RiskLevel.HIGH,
            required_sandbox=SandboxProfile.NONE,
            allowed_roles=frozenset({"admin"}),
            parameter_schema={
                "required": ["path"],
                "properties": {"path": {"type": "string"}},
            },
        ),
        validator=_validate_fs_delete_args,
    )

    registry.register(
        ToolDefinition(
            name="shell_exec",
            description="Execute an allowlisted binary with structured arguments (shell=False).",
            category="shell",
            default_risk=RiskLevel.HIGH,
            required_sandbox=SandboxProfile.SUBPROCESS_RESTRICTED,
            allowed_roles=frozenset({"developer", "admin"}),
            parameter_schema={
                "required": ["executable", "args"],
                "properties": {
                    "executable": {"type": "string"},
                    "args": {"type": "array", "items": {"type": "string"}},
                },
            },
        ),
        validator=_validate_shell_exec_args,
    )

    return registry
