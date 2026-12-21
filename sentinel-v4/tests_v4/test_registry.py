"""Tests for Sentinel V4 ToolRegistry."""

import pytest

from sentinel_v4.contracts import ToolRegistry
from sentinel_v4.models import RiskLevel, SandboxProfile, ToolDefinition
from sentinel_v4.registry import InMemoryToolRegistry, create_default_registry


def test_default_registry_conforms_to_protocol():
    registry = create_default_registry()
    assert isinstance(registry, ToolRegistry)
    names = {tool.name for tool in registry.list_tools()}
    assert names == {"fs_read", "fs_write", "fs_delete", "shell_exec"}


def test_duplicate_registration_rejected():
    registry = InMemoryToolRegistry()
    tool_def = ToolDefinition(
        name="custom_read",
        description="Custom read tool",
        category="filesystem",
        default_risk=RiskLevel.LOW,
        required_sandbox=SandboxProfile.NONE,
        allowed_roles=frozenset({"developer"}),
    )
    registry.register(tool_def)
    with pytest.raises(ValueError, match="already registered"):
        registry.register(tool_def)


def test_unknown_tool_and_invalid_arguments_rejected():
    registry = create_default_registry()

    assert registry.get("nonexistent_tool") is None
    ok, err = registry.validate_arguments("nonexistent_tool", {})
    assert not ok
    assert "Unknown tool" in (err or "")

    # Unexpected extra key
    ok, err = registry.validate_arguments("fs_read", {"path": "a.txt", "extra": 1})
    assert not ok

    # Missing required key
    ok, err = registry.validate_arguments("fs_write", {"path": "a.txt"})
    assert not ok

    # Wrong argument type for shell_exec
    ok, err = registry.validate_arguments(
        "shell_exec",
        {"executable": "git", "args": "status"},
    )
    assert not ok

    # Valid arguments pass
    ok, err = registry.validate_arguments(
        "shell_exec",
        {"executable": "git", "args": ["status"]},
    )
    assert ok and err is None


def test_registry_schema_immutability_against_caller_mutation():
    registry = InMemoryToolRegistry()
    caller_schema = {
        "required": ["path"],
        "properties": {"path": {"type": "string"}},
    }
    tool_def = ToolDefinition(
        name="custom_tool",
        description="Custom tool",
        category="filesystem",
        default_risk=RiskLevel.LOW,
        required_sandbox=SandboxProfile.NONE,
        allowed_roles=frozenset({"developer"}),
        parameter_schema=caller_schema,
    )
    registry.register(tool_def)

    # 1. Mutate original caller schema dict and ToolDefinition after registration.
    caller_schema["required"].append("injected")
    tool_def.parameter_schema["required"].append("injected_2")

    fetched = registry.get("custom_tool")
    assert fetched is not None
    assert fetched.parameter_schema["required"] == ["path"]

    # 2. Mutate object returned by registry.get().
    fetched.parameter_schema["required"].append("mutated_via_get")
    assert registry.get("custom_tool").parameter_schema["required"] == ["path"]

    # 3. Mutate object returned by registry.list_tools().
    listed = registry.list_tools()
    listed[0].parameter_schema["required"].append("mutated_via_list")
    assert registry.get("custom_tool").parameter_schema["required"] == ["path"]
