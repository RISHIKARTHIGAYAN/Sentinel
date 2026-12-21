"""Per-session sandbox workspace allocation and containment validation."""

from __future__ import annotations

from pathlib import Path
import re

from sentinel_v4.validators.filesystem import _is_contained, _is_reparse_or_symlink

_SAFE_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")


class WorkspaceIsolationError(RuntimeError):
    """Raised when sandbox_root or a session workspace fails containment checks."""


def _validate_session_id(session_id: str) -> None:
    if not isinstance(session_id, str) or not _SAFE_SESSION_ID_RE.fullmatch(session_id):
        raise WorkspaceIsolationError("Invalid session identifier for workspace allocation")


def _assert_no_reparse_chain(path: Path) -> None:
    """Reject symlinks and Windows reparse points on path and any existing ancestors."""
    if (path.exists() or path.is_symlink()) and _is_reparse_or_symlink(path):
        raise WorkspaceIsolationError("Refusing symlink or Windows reparse-point path")
    for ancestor in path.parents:
        if (ancestor.exists() or ancestor.is_symlink()) and _is_reparse_or_symlink(ancestor):
            raise WorkspaceIsolationError(
                "Refusing path under symlink or Windows reparse-point ancestor"
            )


def ensure_safe_sandbox_root(sandbox_root: Path) -> Path:
    """Create (if missing) and validate the configured sandbox_root directory."""
    if not sandbox_root.is_absolute():
        raise WorkspaceIsolationError("sandbox_root must be an absolute path")

    _assert_no_reparse_chain(sandbox_root)
    try:
        sandbox_root.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise WorkspaceIsolationError("Failed to initialize sandbox_root") from exc

    _assert_no_reparse_chain(sandbox_root)
    if not sandbox_root.is_dir():
        raise WorkspaceIsolationError("sandbox_root must be a directory")

    try:
        resolved = sandbox_root.resolve(strict=True)
    except OSError as exc:
        raise WorkspaceIsolationError("sandbox_root could not be resolved") from exc

    if _is_reparse_or_symlink(resolved):
        raise WorkspaceIsolationError("Resolved sandbox_root cannot be a symlink or reparse point")

    return resolved


def allocate_session_workspace(sandbox_root: Path, session_id: str) -> Path:
    """Atomically allocate a dedicated per-session directory strictly inside sandbox_root."""
    _validate_session_id(session_id)
    safe_base = ensure_safe_sandbox_root(sandbox_root)
    session_dir = safe_base / session_id

    if session_dir.exists() or session_dir.is_symlink():
        raise WorkspaceIsolationError(
            "Session workspace directory already exists; refusing silent reuse"
        )

    try:
        session_dir.mkdir(parents=False, exist_ok=False)
    except OSError as exc:
        raise WorkspaceIsolationError("Failed to create isolated session workspace") from exc

    if _is_reparse_or_symlink(session_dir):
        raise WorkspaceIsolationError("Created session workspace is a symlink or reparse point")

    try:
        resolved = session_dir.resolve(strict=True)
    except OSError as exc:
        raise WorkspaceIsolationError("Session workspace could not be resolved") from exc

    if resolved == safe_base or not _is_contained(resolved, safe_base):
        raise WorkspaceIsolationError("Session workspace escaped sandbox_root")
    if resolved.parent != safe_base or resolved.name != session_id:
        raise WorkspaceIsolationError("Session workspace structure mismatch")

    return resolved


def validate_session_workspace(
    stored_workspace: str,
    *,
    sandbox_root: Path,
    session_id: str,
) -> Path:
    """Re-validate a stored session workspace_root before every execution."""
    _validate_session_id(session_id)
    safe_base = ensure_safe_sandbox_root(sandbox_root)

    if not isinstance(stored_workspace, str) or not stored_workspace.strip():
        raise WorkspaceIsolationError("Stored session workspace is empty")

    candidate = Path(stored_workspace)
    if not candidate.is_absolute():
        raise WorkspaceIsolationError("Stored session workspace must be absolute")

    _assert_no_reparse_chain(candidate)
    if not candidate.exists() or not candidate.is_dir():
        raise WorkspaceIsolationError("Session workspace directory does not exist")

    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise WorkspaceIsolationError("Session workspace could not be resolved") from exc

    if resolved == safe_base:
        raise WorkspaceIsolationError("Session workspace cannot equal sandbox_root")
    if not _is_contained(resolved, safe_base):
        raise WorkspaceIsolationError("Session workspace is outside configured sandbox_root")
    if resolved.parent != safe_base or resolved.name != session_id:
        raise WorkspaceIsolationError("Session workspace does not match session identity")

    return resolved
