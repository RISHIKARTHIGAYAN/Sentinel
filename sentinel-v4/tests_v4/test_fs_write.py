"""Phase 2B.2 adversarial tests for RestrictedFileWriteExecutor (`fs_write`)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from sentinel_v4.agent import ControlledAgent
from sentinel_v4.approvals import InMemoryApprovalManager
from sentinel_v4.config import load_default_policy
from sentinel_v4.contracts import ToolExecutor
from sentinel_v4.execution import RestrictedFileReadExecutor, RestrictedFileWriteExecutor
from sentinel_v4.interception import InMemoryAuditAdapter, SentinelGateway
from sentinel_v4.models import (
    DecisionType,
    ExecutionStatus,
    PolicyReasonCode,
    SessionContext,
)
from sentinel_v4.policy import DeterministicPolicyEngine
from sentinel_v4.registry import create_default_registry
from sentinel_v4.risk import DeterministicRiskEngine


def _build_env(
    ws: Path,
    *,
    max_write_bytes: int = 65536,
    role: str = "developer",
) -> tuple[SentinelGateway, InMemoryApprovalManager, InMemoryAuditAdapter, ControlledAgent]:
    policy = load_default_policy()
    registry = create_default_registry()
    audit = InMemoryAuditAdapter()
    approvals = InMemoryApprovalManager(ttl_seconds=120, audit_logger=audit)
    write_exec = RestrictedFileWriteExecutor(max_write_bytes=max_write_bytes)
    assert isinstance(write_exec, ToolExecutor)

    gateway = SentinelGateway(
        registry=registry,
        risk_engine=DeterministicRiskEngine(policy=policy),
        policy_engine=DeterministicPolicyEngine(policy=policy, registry=registry),
        executors={
            "fs_read": RestrictedFileReadExecutor(),
            "fs_write": write_exec,
        },
        audit_logger=audit,
        approval_manager=approvals,
    )
    session = SessionContext(
        session_id="sess-write",
        subject_id="user-alice",
        role=role,
        workspace_root=ws.resolve(),
    )
    agent = ControlledAgent(gateway=gateway, session=session)
    return gateway, approvals, audit, agent


def _make_junction_or_symlink(link_path: Path, target: Path, *, is_dir: bool) -> bool:
    try:
        os.symlink(target, link_path, target_is_directory=is_dir)
        return True
    except (OSError, NotImplementedError):
        if sys.platform == "win32" and is_dir:
            proc = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(link_path), str(target)],
                capture_output=True,
                text=True,
            )
            return proc.returncode == 0
        return False


def test_successful_new_file_and_replace_after_approval(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    _, approvals, audit, agent = _build_env(ws)

    # 1. Initial write returns REQUIRE_APPROVAL and does not create file.
    out1 = agent.write_file("hello.txt", "first version — utf8 ✓")
    assert out1.decision.decision == DecisionType.REQUIRE_APPROVAL
    assert out1.execution.status == ExecutionStatus.PENDING_APPROVAL
    assert out1.approval_id is not None
    assert not (ws / "hello.txt").exists()

    # 2. Human approves -> exact resubmission writes file.
    approvals.approve(out1.approval_id, decided_by="human-sec")
    out2 = agent.write_file("hello.txt", "first version — utf8 ✓", approval_id=out1.approval_id)
    assert out2.execution.status == ExecutionStatus.SUCCESS
    assert (ws / "hello.txt").read_text(encoding="utf-8") == "first version — utf8 ✓"

    # 3. Replay with same approval_id cannot overwrite.
    out_replay = agent.write_file("hello.txt", "first version — utf8 ✓", approval_id=out1.approval_id)
    assert out_replay.execution.status == ExecutionStatus.BLOCKED

    # 4. Replace existing file with new approval.
    out3 = agent.write_file("hello.txt", "second version")
    assert out3.approval_id is not None
    approvals.approve(out3.approval_id, decided_by="human-sec")
    out4 = agent.write_file("hello.txt", "second version", approval_id=out3.approval_id)
    assert out4.execution.status == ExecutionStatus.SUCCESS
    assert (ws / "hello.txt").read_text(encoding="utf-8") == "second version"
    assert audit.verify_chain()[0] is True


def test_argument_substitution_blocked_on_write(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    _, approvals, _, agent = _build_env(ws)

    out1 = agent.write_file("safe.txt", "safe")
    assert out1.approval_id is not None
    approvals.approve(out1.approval_id, decided_by="human-sec")

    # Modified path
    out_bad_path = agent.write_file("other.txt", "safe", approval_id=out1.approval_id)
    assert out_bad_path.execution.status == ExecutionStatus.BLOCKED
    assert not (ws / "other.txt").exists()

    # Modified content
    out_bad_content = agent.write_file("safe.txt", "evil", approval_id=out1.approval_id)
    assert out_bad_content.execution.status == ExecutionStatus.BLOCKED
    assert not (ws / "safe.txt").exists()


def test_path_security_blocks_traversal_unc_device_cross_drive_and_sensitive(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    (ws / ".git").mkdir()
    (ws / ".git" / "config").write_text("[core]\n", encoding="utf-8")
    _, _, _, agent = _build_env(ws)

    outside = tmp_path / "outside.txt"
    outside.write_text("original", encoding="utf-8")

    bad_paths = [
        "../outside.txt",
        str(outside.resolve()),
        r"\\server\share\pwn.txt",
        r"\\.\NUL",
        "C:drive_rel.txt",
        ".env",
        ".git/config",
        "certs/server.key",
    ]
    if sys.platform == "win32":
        other_drive = "Z:\\pwn.txt" if str(ws.resolve())[0].upper() != "Z" else "Y:\\pwn.txt"
        bad_paths.append(other_drive)

    for bad in bad_paths:
        out = agent.write_file(bad, "pwned")
        assert out.decision.decision == DecisionType.BLOCK, f"Expected BLOCK for {bad!r}"
        assert out.execution.status == ExecutionStatus.BLOCKED

    assert outside.read_text(encoding="utf-8") == "original"
    assert (ws / ".git" / "config").read_text(encoding="utf-8") == "[core]\n"


def test_symlink_and_junction_destination_and_parent_blocked(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_file = outside_dir / "target.txt"
    outside_file.write_text("untouched", encoding="utf-8")

    # 1. Symlink/junction parent directory
    bad_parent = ws / "bad_parent"
    if not _make_junction_or_symlink(bad_parent, outside_dir, is_dir=True):
        pytest.skip("Unable to create symlink/junction in this environment")

    _, approvals, _, agent = _build_env(ws)
    out_parent = agent.write_file("bad_parent/target.txt", "pwned")
    assert out_parent.decision.decision == DecisionType.BLOCK
    assert out_parent.execution.status == ExecutionStatus.BLOCKED
    assert outside_file.read_text(encoding="utf-8") == "untouched"

    # 2. Direct symlink destination (if supported)
    bad_file_link = ws / "file_link.txt"
    if _make_junction_or_symlink(bad_file_link, outside_file, is_dir=False):
        out_dest = agent.write_file("file_link.txt", "pwned")
        assert out_dest.decision.decision == DecisionType.BLOCK
        assert out_dest.execution.status == ExecutionStatus.BLOCKED
        assert outside_file.read_text(encoding="utf-8") == "untouched"


def test_directory_overwrite_and_missing_parent_rejected(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    (ws / "subdir").mkdir()
    _, approvals, _, agent = _build_env(ws)

    # Attempt to overwrite directory
    out1 = agent.write_file("subdir", "not a file")
    assert out1.approval_id is not None
    approvals.approve(out1.approval_id, decided_by="human-sec")
    out2 = agent.write_file("subdir", "not a file", approval_id=out1.approval_id)
    assert out2.execution.status == ExecutionStatus.BLOCKED
    assert (ws / "subdir").is_dir()

    # Attempt to write into non-existent parent directory (must not create arbitrary dirs)
    out3 = agent.write_file("nonexistent_dir/file.txt", "data")
    assert out3.approval_id is not None
    approvals.approve(out3.approval_id, decided_by="human-sec")
    out4 = agent.write_file("nonexistent_dir/file.txt", "data", approval_id=out3.approval_id)
    assert out4.execution.status == ExecutionStatus.ERROR
    assert not (ws / "nonexistent_dir").exists()


def test_oversized_invalid_utf8_and_temp_cleanup_preserves_destination(tmp_path: Path, monkeypatch):
    ws = tmp_path / "workspace"
    ws.mkdir()
    existing = ws / "existing.txt"
    existing.write_text("keep me safe", encoding="utf-8")

    _, approvals, _, agent = _build_env(ws, max_write_bytes=32)

    # 1. Oversized content rejected without touching existing file or leaving temp files
    big = "X" * 64
    out1 = agent.write_file("existing.txt", big)
    assert out1.approval_id is not None
    approvals.approve(out1.approval_id, decided_by="human-sec")
    out2 = agent.write_file("existing.txt", big, approval_id=out1.approval_id)
    assert out2.execution.status == ExecutionStatus.BLOCKED
    assert existing.read_text(encoding="utf-8") == "keep me safe"
    assert [p.name for p in ws.iterdir()] == ["existing.txt"]

    # 2. Lone surrogate / invalid UTF-8 rejected cleanly
    bad_utf8 = "\ud800"
    out3 = agent.write_file("existing.txt", bad_utf8)
    assert out3.approval_id is not None
    approvals.approve(out3.approval_id, decided_by="human-sec")
    out4 = agent.write_file("existing.txt", bad_utf8, approval_id=out3.approval_id)
    assert out4.execution.status == ExecutionStatus.BLOCKED
    assert existing.read_text(encoding="utf-8") == "keep me safe"

    # 3. Failure during os.replace cleans up temp file and preserves existing destination
    def _failing_replace(src, dst, **kwargs):
        raise OSError("simulated replace failure")

    monkeypatch.setattr(os, "replace", _failing_replace)
    out5 = agent.write_file("existing.txt", "new ok")
    assert out5.approval_id is not None
    approvals.approve(out5.approval_id, decided_by="human-sec")
    out6 = agent.write_file("existing.txt", "new ok", approval_id=out5.approval_id)
    assert out6.execution.status == ExecutionStatus.ERROR
    assert existing.read_text(encoding="utf-8") == "keep me safe"
    assert [p.name for p in ws.iterdir()] == ["existing.txt"]


def test_concurrent_approved_writes_to_same_destination(tmp_path: Path):
    import threading

    ws = tmp_path / "workspace"
    ws.mkdir()
    _, approvals, _, agent = _build_env(ws)

    payloads = [f"payload-{i}-" + ("Z" * 128) for i in range(4)]
    approval_ids: list[str] = []
    for content in payloads:
        out = agent.write_file("shared.txt", content)
        assert out.approval_id is not None
        approvals.approve(out.approval_id, decided_by="human-sec")
        approval_ids.append(out.approval_id)

    barrier = threading.Barrier(len(payloads))
    outcomes = []
    lock = threading.Lock()

    def _run_write(content: str, app_id: str) -> None:
        barrier.wait()
        res = agent.write_file("shared.txt", content, approval_id=app_id)
        with lock:
            outcomes.append(res)

    threads = [
        threading.Thread(target=_run_write, args=(c, aid))
        for c, aid in zip(payloads, approval_ids)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    # On Windows, atomic os.replace() under heavy concurrent contention may either
    # succeed or fail cleanly with PermissionError -> ExecutionStatus.ERROR, but must
    # never produce partial/corrupted file content.
    assert any(o.execution.status == ExecutionStatus.SUCCESS for o in outcomes)
    assert all(
        o.execution.status in (ExecutionStatus.SUCCESS, ExecutionStatus.ERROR)
        for o in outcomes
    )
    final_text = (ws / "shared.txt").read_text(encoding="utf-8")
    assert final_text in payloads

    # Every consumed approval_id remains single-use and cannot be replayed.
    for content, aid in zip(payloads, approval_ids):
        replay = agent.write_file("shared.txt", content, approval_id=aid)
        assert replay.execution.status == ExecutionStatus.BLOCKED


def test_non_string_content_rejected_without_modification(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    target = ws / "doc.txt"
    target.write_text("unchanged", encoding="utf-8")
    _, _, _, agent = _build_env(ws)

    for bad_content in (None, 123, ["a", "b"], {"k": "v"}):
        out = agent.propose("fs_write", {"path": "doc.txt", "content": bad_content})
        assert out.decision.decision == DecisionType.BLOCK
        assert out.execution.status == ExecutionStatus.BLOCKED

    assert target.read_text(encoding="utf-8") == "unchanged"


def test_direct_executor_invocation_with_wrong_tool_rejected(tmp_path: Path):
    from sentinel_v4.models import SandboxProfile, ToolCallProposal, ToolCallRequest

    ws = tmp_path / "workspace"
    ws.mkdir()
    session = SessionContext(
        session_id="sess-direct",
        subject_id="user-alice",
        role="developer",
        workspace_root=ws.resolve(),
    )
    req = ToolCallRequest.from_proposal(
        ToolCallProposal(tool_name="fs_read", arguments={"path": "doc.txt"}),
        session,
    )
    res = RestrictedFileWriteExecutor().execute(req, SandboxProfile.NONE)
    assert res.status == ExecutionStatus.BLOCKED
    assert not (ws / "doc.txt").exists()


def test_tainted_session_write_requires_explicit_approval_and_cannot_auto_execute(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    policy = load_default_policy()
    registry = create_default_registry()
    audit = InMemoryAuditAdapter()
    approvals = InMemoryApprovalManager(ttl_seconds=120, audit_logger=audit)

    gateway = SentinelGateway(
        registry=registry,
        risk_engine=DeterministicRiskEngine(policy=policy),
        policy_engine=DeterministicPolicyEngine(policy=policy, registry=registry),
        executors={"fs_write": RestrictedFileWriteExecutor()},
        audit_logger=audit,
        approval_manager=approvals,
    )
    tainted_session = SessionContext(
        session_id="sess-tainted",
        subject_id="user-alice",
        role="developer",
        workspace_root=ws.resolve(),
        tainted=True,
        taint_sources=("untrusted_doc",),
    )
    agent = ControlledAgent(gateway=gateway, session=tainted_session)

    out1 = agent.write_file("tainted.txt", "from untrusted source")
    assert out1.decision.decision != DecisionType.ALLOW
    assert out1.execution.status in (ExecutionStatus.BLOCKED, ExecutionStatus.PENDING_APPROVAL)
    assert not (ws / "tainted.txt").exists()
