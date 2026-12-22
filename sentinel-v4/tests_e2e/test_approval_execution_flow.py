"""Real-browser E2E: login -> session -> agent -> approval -> execution -> audit -> replay."""

from __future__ import annotations

import re

from playwright.sync_api import Page, expect

from harness import (
    E2E_FILE_CONTENT,
    E2E_FILE_NAME,
    E2E_TASK,
    FRONTEND_ORIGIN,
    TEST_PASSWORD,
    APPROVER_USERNAME,
    PROPOSER_USERNAME,
)

REPLAY_JS = """
async (payload) => {
  const sessionResp = await fetch('/api/v1/auth/session', { credentials: 'include' });
  const session = await sessionResp.json();
  const resp = await fetch('/api/v1/tools/propose', {
    method: 'POST',
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': session.csrf_token,
    },
    body: JSON.stringify({
      session_id: payload.session_id,
      tool_name: 'fs_write',
      arguments: { path: payload.path, content: payload.content },
      approval_id: payload.approval_id,
      rationale: 'E2E replay attempt',
    }),
  });
  return { status: resp.status, body: await resp.json() };
}
"""


def _login(page: Page, username: str, password: str, badge: str) -> None:
    page.goto(f"{FRONTEND_ORIGIN}/")
    page.get_by_label("Username").fill(username)
    page.get_by_label("Password").fill(password)
    page.get_by_role("button", name="Sign In", exact=True).click()
    expect(page.get_by_text(badge, exact=True)).to_be_visible(timeout=20_000)


def _approval_row(page: Page, approval_id: str):
    return page.get_by_role("row").filter(has_text=approval_id)


def _save_artifacts(e2e, pages: dict[str, Page]) -> None:
    for name, page in pages.items():
        try:
            page.screenshot(
                path=str(e2e.artifacts_dir / f"{name}.png"), full_page=True
            )
        except Exception:
            pass


def test_complete_browser_approval_execution_and_replay(e2e):
    session = e2e.session
    assert session is not None
    session_id = session.session_id
    file_path = e2e.file_path

    proposer_ctx = e2e.new_context()
    approver_ctx = e2e.new_context()
    pages: dict[str, Page] = {}
    try:
        proposer_page = proposer_ctx.new_page()
        approver_page = approver_ctx.new_page()
        pages = {"proposer": proposer_page, "approver": approver_page}

        try:
            # --- A. Authentication (two isolated contexts) -----------------
            _login(proposer_page, PROPOSER_USERNAME, TEST_PASSWORD, "Proposer Session")
            _login(approver_page, APPROVER_USERNAME, TEST_PASSWORD, "Approver Session")
            expect(
                proposer_page.get_by_text("Approver Session", exact=True)
            ).to_have_count(0)
            expect(
                approver_page.get_by_text("Proposer Session", exact=True)
            ).to_have_count(0)

            # --- B. Runtime: deterministic approval-gated proposal ----------
            proposer_page.goto(f"{FRONTEND_ORIGIN}/runtime")
            agent_card = proposer_page.locator(".card").filter(
                has_text="Controlled Agent Task Runner"
            )
            expect(agent_card).to_be_visible()

            agent_card.get_by_label("Session").select_option(value=session_id)
            agent_card.get_by_label("Task").fill(E2E_TASK)
            agent_card.get_by_role(
                "button", name="Run Agent Task", exact=True
            ).click()

            approval_alert = agent_card.locator(".alert").filter(
                has_text="Approval required"
            )
            expect(approval_alert).to_be_visible(timeout=30_000)
            expect(
                agent_card.get_by_text("State: awaiting_approval", exact=True)
            ).to_be_visible()

            pending_text = approval_alert.inner_text()
            match = re.search(r"Pending ID:\s*(\S+)", pending_text)
            assert match is not None, f"pending approval id not shown: {pending_text!r}"
            approval_id = match.group(1)

            # No file may exist before approval execution.
            assert not file_path.exists(), (
                f"file must not be created before approval: {file_path}"
            )

            # --- C. Approval Center (approver context) ----------------------
            approver_page.goto(f"{FRONTEND_ORIGIN}/approvals")
            row = _approval_row(approver_page, approval_id)
            expect(row).to_be_visible(timeout=20_000)
            row.get_by_role("button", name="Approve", exact=True).click()

            modal = approver_page.locator(".modal-card")
            expect(modal).to_be_visible()
            modal.get_by_role("button", name="Confirm approve", exact=True).click()
            expect(approver_page.locator(".modal-card")).to_have_count(0)
            expect(
                row.locator("span.badge").filter(has_text="APPROVED")
            ).to_be_visible(timeout=20_000)

            # Approval alone must not execute the tool.
            assert not file_path.exists(), (
                "approval decision must not execute the tool"
            )

            # --- D. Execution (proposer context, real UI action) ------------
            proposer_page.goto(f"{FRONTEND_ORIGIN}/approvals")
            row = _approval_row(proposer_page, approval_id)
            expect(row).to_be_visible(timeout=20_000)
            expect(
                row.locator("span.badge").filter(has_text="APPROVED")
            ).to_be_visible(timeout=20_000)
            row.get_by_role("button", name="Execute", exact=True).click()

            expect(
                proposer_page.locator(".alert").filter(has_text="status=SUCCESS")
            ).to_be_visible(timeout=20_000)

            assert file_path.is_file(), f"expected created file at {file_path}"
            assert file_path.read_text(encoding="utf-8") == E2E_FILE_CONTENT

            # --- E. Audit Explorer (approver context) -----------------------
            approver_page.goto(f"{FRONTEND_ORIGIN}/audit")
            for event_type in (
                "approval_requested",
                "approval_granted",
                "approval_consumed",
                "execution_outcome",
            ):
                expect(
                    approver_page.get_by_role("row").filter(has_text=event_type).first
                ).to_be_visible(timeout=20_000)

            approver_page.get_by_role(
                "button", name="Verify Chain", exact=True
            ).click()
            verification = approver_page.locator(".alert-success")
            expect(verification).to_be_visible(timeout=20_000)
            assert "VERIFIED" in verification.inner_text()

            # --- F. Replay prevention (proposer context) --------------------
            proposer_page.goto(f"{FRONTEND_ORIGIN}/approvals")
            row = _approval_row(proposer_page, approval_id)
            expect(row).to_be_visible(timeout=20_000)
            expect(
                row.locator("span.badge").filter(has_text="CONSUMED")
            ).to_be_visible(timeout=20_000)
            assert row.get_by_role("button", name="Execute", exact=True).count() == 0

            replay = proposer_page.evaluate(
                REPLAY_JS,
                {
                    "session_id": session_id,
                    "approval_id": approval_id,
                    "path": E2E_FILE_NAME,
                    "content": E2E_FILE_CONTENT,
                },
            )
            assert replay["status"] == 200, replay
            assert replay["body"]["execution_status"] == "BLOCKED", replay
            assert replay["body"]["decision"] in ("REQUIRE_APPROVAL", "DENY"), replay

            # No duplicate write: exact content preserved.
            assert file_path.read_text(encoding="utf-8") == E2E_FILE_CONTENT
            assert list(file_path.parent.glob(E2E_FILE_NAME)) == [file_path]
        except Exception:
            _save_artifacts(e2e, pages)
            raise
    finally:
        proposer_ctx.close()
        approver_ctx.close()
