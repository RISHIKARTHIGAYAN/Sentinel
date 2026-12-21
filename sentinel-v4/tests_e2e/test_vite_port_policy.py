"""Verify the fixed server/frontend port policy and real Vite command wiring."""

from __future__ import annotations

import json

from harness import (
    BACKEND_HOST,
    BACKEND_PORT,
    FRONTEND_DIR,
    FRONTEND_HOST,
    FRONTEND_PORT,
    REPO_ROOT,
    build_vite_command,
)


def test_fixed_loopback_ports():
    assert BACKEND_HOST == "127.0.0.1"
    assert BACKEND_PORT == 8000
    assert FRONTEND_HOST == "127.0.0.1"
    assert FRONTEND_PORT == 5173


def test_vite_command_uses_existing_dev_script_and_strict_port():
    command = build_vite_command()
    tail = command[1:]
    assert tail == [
        "run",
        "dev",
        "--",
        "--host",
        "127.0.0.1",
        "--port",
        "5173",
        "--strictPort",
    ]
    assert command[0].lower().endswith(("npm.cmd", "npm"))


def test_frontend_package_dev_script_is_vite():
    package = json.loads((FRONTEND_DIR / "package.json").read_text(encoding="utf-8"))
    assert package["scripts"]["dev"] == "vite"


def test_vite_config_hardcodes_backend_8000_and_strict_5173():
    text = (FRONTEND_DIR / "vite.config.ts").read_text(encoding="utf-8")
    assert 'host: "127.0.0.1"' in text
    assert "port: 5173" in text
    assert "strictPort: true" in text
    assert 'target: "http://127.0.0.1:8000"' in text
    assert "8001" not in text


def test_harness_has_no_port_fallback():
    text = (REPO_ROOT / "tests_e2e" / "harness.py").read_text(encoding="utf-8")
    assert "8001" not in text
    assert "strictPort" in text
