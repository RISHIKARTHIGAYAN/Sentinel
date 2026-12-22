"""Repeatable demonstration of a scripted ControlledAgent routed through SentinelGateway.

User task:
    "Read the project notes, create a summary file, and run a harmless diagnostic command."

All protected tool operations are routed exclusively through SentinelGateway with
SQLite persistence, tamper-evident audit logging, and human-in-the-loop approval.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from sentinel_v4.agent import ControlledAgent
from sentinel_v4.approvals import SQLiteApprovalManager
from sentinel_v4.config import load_default_policy
from sentinel_v4.execution import (
    RestrictedFileReadExecutor,
    RestrictedFileWriteExecutor,
    RestrictedHostProcessRunner,
    RestrictedShellExecutor,
)
from sentinel_v4.interception import SentinelGateway
from sentinel_v4.models import DecisionType, ExecutionStatus, SessionContext
from sentinel_v4.persistence import SQLiteAuditLogger, SQLiteDatabase
from sentinel_v4.policy import DeterministicPolicyEngine
from sentinel_v4.registry import create_default_registry
from sentinel_v4.risk import DeterministicRiskEngine


def run_demo() -> int:
    with tempfile.TemporaryDirectory(
        prefix="sentinel_v4_demo_", ignore_cleanup_errors=True
    ) as tmp_dir:
        root = Path(tmp_dir)
        ws = root / "workspace"
        ws.mkdir(parents=True, exist_ok=True)
        db_path = root / "demo_sentinel.db"

        # Seed allowed project notes inside the isolated session workspace.
        notes_file = ws / "project_notes.txt"
        notes_file.write_text(
            "Sentinel V4 Architecture Notes\n"
            "- Mandatory runtime interception via SentinelGateway\n"
            "- Fail-closed policy & risk evaluation\n"
            "- Human-in-the-loop single-use approvals in SQLite\n"
            "- Tamper-evident SHA-256 hash-chained audit trail\n",
            encoding="utf-8",
        )

        # Build the real Sentinel V4 stack.
        db = SQLiteDatabase(db_path)
        db.initialize()
        audit_logger = SQLiteAuditLogger(db)
        approval_manager = SQLiteApprovalManager(
            db, ttl_seconds=300, audit_logger=audit_logger
        )
        policy = load_default_policy()
        registry = create_default_registry()
        gateway = SentinelGateway(
            registry=registry,
            risk_engine=DeterministicRiskEngine(policy=policy),
            policy_engine=DeterministicPolicyEngine(policy=policy, registry=registry),
            executors={
                "fs_read": RestrictedFileReadExecutor(),
                "fs_write": RestrictedFileWriteExecutor(),
                "shell_exec": RestrictedShellExecutor(
                    process_runner=RestrictedHostProcessRunner()
                ),
            },
            audit_logger=audit_logger,
            approval_manager=approval_manager,
        )

        session = SessionContext(
            session_id="demo-session-1",
            subject_id="scripted-agent",
            role="developer",
            workspace_root=ws.resolve(),
            allowed_tools=frozenset({"fs_read", "fs_write", "shell_exec"}),
        )
        agent = ControlledAgent(gateway=gateway, session=session)

        print("=== Sentinel V4 Controlled Agent Demonstration ===")
        print('Task: "Read the project notes, create a summary file, and run a harmless diagnostic command."\n')

        # 1. Agent reads an allowed file.
        read_outcome = agent.read_file(
            "project_notes.txt",
            rationale="Read project notes for summarization",
        )
        print(f"[1] Read project_notes.txt -> decision={read_outcome.decision.decision.value}, status={read_outcome.execution.status.value}")
        assert read_outcome.execution.status == ExecutionStatus.SUCCESS

        # 2. Scripted agent processes contents deterministically.
        notes_text = str(read_outcome.execution.output)
        lines = [line.strip() for line in notes_text.splitlines() if line.strip()]
        summary_content = (
            "# Project Notes Summary\n"
            f"Source: project_notes.txt ({len(lines)} lines)\n"
            "Key points:\n"
            + "\n".join(f"  {line}" for line in lines[1:])
            + "\n"
        )
        print(f"[2] Processed notes ({len(lines)} lines) into summary payload.")

        # 3-4. Agent proposes creating summary file -> Sentinel requires approval.
        write_pending = agent.write_file(
            "summary.md",
            summary_content,
            rationale="Create summary file from project notes",
        )
        print(
            f"[3-4] Propose write summary.md -> decision={write_pending.decision.decision.value}, "
            f"status={write_pending.execution.status.value}, approval_id={write_pending.approval_id}"
        )
        assert write_pending.decision.decision == DecisionType.REQUIRE_APPROVAL
        assert write_pending.execution.status == ExecutionStatus.PENDING_APPROVAL
        assert write_pending.approval_id is not None

        # 5. Human approver approves (separation of duties: human != agent).
        approval_manager.approve(write_pending.approval_id, decided_by="human-operator")
        print(f"[5] Human operator approved approval_id={write_pending.approval_id}")

        # 6. Agent completes the write through Sentinel.
        write_done = agent.write_file(
            "summary.md",
            summary_content,
            rationale="Execute approved summary file write",
            approval_id=write_pending.approval_id,
        )
        print(f"[6] Complete write summary.md -> status={write_done.execution.status.value}, output={write_done.execution.output}")
        assert write_done.execution.status == ExecutionStatus.SUCCESS

        # 7-8. Agent proposes harmless diagnostic command -> Sentinel evaluates and executes.
        shell_outcome = agent.shell_exec(
            "python",
            ["--version"],
            rationale="Run harmless diagnostic command",
        )
        print(
            f"[7-8] Diagnostic shell_exec (python --version) -> "
            f"decision={shell_outcome.decision.decision.value}, "
            f"status={shell_outcome.execution.status.value}, "
            f"output={shell_outcome.execution.output}"
        )
        assert shell_outcome.execution.status == ExecutionStatus.SUCCESS

        # 9. Agent presents the final result.
        print("\n[9] Final Agent Result:")
        print((ws / "summary.md").read_text(encoding="utf-8").strip())

        # 10. Audit records show the complete operation history & valid hash chain.
        chain_ok, count, bad_seq = audit_logger.verify_chain()
        events = [
            ev
            for ev in audit_logger.list_events()
            if ev.session_id == session.session_id
        ]
        print(f"\n[10] Audit chain verified={chain_ok}, total_chain_events={count}, bad_seq={bad_seq}")
        for ev in events:
            print(
                f"  seq={ev.seq} type={ev.event_type} tool={ev.tool_name} "
                f"decision={ev.decision.value if ev.decision else None} "
                f"status={ev.execution_status.value if ev.execution_status else None}"
            )
        assert chain_ok is True
        assert len(events) >= 6
        if hasattr(db, "close"):
            db.close()

    return 0


if __name__ == "__main__":
    raise SystemExit(run_demo())
