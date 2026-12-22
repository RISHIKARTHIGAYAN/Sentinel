"""Filesystem path containment, Windows hazard, symlink, and sensitive-path validator."""

from __future__ import annotations

import fnmatch
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from sentinel_v4.models import PolicyReasonCode

DEFAULT_SENSITIVE_PATTERNS: tuple[str, ...] = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.pfx",
    "*.db",
    "*.sqlite",
    "*.sqlite3",
    "tokens.json",
    ".ssh/*",
    ".aws/*",
    ".venv/*",
    ".git/*",
    ".git/config",
    ".git/hooks/*",
)

_URL_ENCODED_TRAVERSAL = re.compile(r"%(?:2e|2f|5c)", re.IGNORECASE)
_DRIVE_RELATIVE_RE = re.compile(r"^[A-Za-z]:(?![\\/])")
_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:[\\/]")


@dataclass(frozen=True)
class FilesystemValidationResult:
    valid: bool
    resolved_path: Path | None = None
    reason_code: PolicyReasonCode | None = None
    reason: str | None = None
    in_workspace: bool = False
    matches_sensitive_path: bool = False


def _is_reparse_or_symlink(path: Path) -> bool:
    """Detect symlinks and Windows junctions/reparse points without following them."""
    if path.is_symlink():
        return True
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        # Fail closed if metadata cannot be inspected.
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(file_attrs & reparse_flag)


def _is_contained(target: Path, workspace_real: Path) -> bool:
    """Check path containment using OS-normalized commonpath, never string prefix."""
    norm_ws = os.path.normcase(str(workspace_real))
    norm_target = os.path.normcase(str(target))
    try:
        return os.path.commonpath([norm_ws, norm_target]) == norm_ws
    except ValueError:
        # Different Windows drives (e.g., C: vs D:) raise ValueError.
        return False


def _matches_sensitive_pattern(
    rel_posix: str,
    parts: tuple[str, ...],
    patterns: tuple[str, ...],
) -> bool:
    rel_lower = rel_posix.lower()
    parts_lower = tuple(p.lower() for p in parts)

    for pattern in patterns:
        pat = pattern.lower().lstrip("/")
        if fnmatch.fnmatch(rel_lower, pat):
            return True
        for part in parts_lower:
            if fnmatch.fnmatch(part, pat):
                return True
        if pat.endswith("/*"):
            dir_name = pat[:-2]
            if dir_name in parts_lower:
                return True
    return False


def validate_filesystem_path(
    raw_path: str,
    workspace_root: Path,
    sensitive_patterns: tuple[str, ...] = DEFAULT_SENSITIVE_PATTERNS,
) -> FilesystemValidationResult:
    """Validate that a proposed path resolves strictly inside workspace_root
    and does not reference UNC/device paths, escaping symlinks, or sensitive files.
    """
    if not isinstance(raw_path, str) or not raw_path.strip():
        return FilesystemValidationResult(
            valid=False,
            reason_code=PolicyReasonCode.INVALID_ARGUMENTS,
            reason="Path must be a non-empty string",
        )

    if "\x00" in raw_path or any(ord(ch) < 32 for ch in raw_path):
        return FilesystemValidationResult(
            valid=False,
            reason_code=PolicyReasonCode.INVALID_ARGUMENTS,
            reason="Path contains null bytes or control characters",
        )

    if _URL_ENCODED_TRAVERSAL.search(raw_path):
        return FilesystemValidationResult(
            valid=False,
            reason_code=PolicyReasonCode.OUT_OF_WORKSPACE,
            reason="URL-encoded path traversal characters are not permitted",
        )

    # Reject UNC paths (\\server\share, //server/share) and Windows device paths (\\.\, \\?\)
    if raw_path.startswith("\\\\") or raw_path.startswith("//"):
        return FilesystemValidationResult(
            valid=False,
            reason_code=PolicyReasonCode.OUT_OF_WORKSPACE,
            reason="UNC and Windows device paths are not permitted",
        )

    # Reject drive-relative paths such as 'C:secret.txt'
    if _DRIVE_RELATIVE_RE.match(raw_path):
        return FilesystemValidationResult(
            valid=False,
            reason_code=PolicyReasonCode.OUT_OF_WORKSPACE,
            reason="Drive-relative paths are not permitted",
        )

    # Reject NTFS Alternate Data Streams (e.g., 'notes.txt:hidden' or 'C:\dir\a.txt:ads')
    check_ads = _DRIVE_PREFIX_RE.sub("", raw_path)
    if ":" in check_ads:
        return FilesystemValidationResult(
            valid=False,
            reason_code=PolicyReasonCode.INVALID_ARGUMENTS,
            reason="Colon / NTFS alternate data streams are not permitted in paths",
        )

    # Reject ambiguous Windows path components ending in trailing dots or spaces
    # (Win32 APIs strip trailing '.' and ' ', which could bypass sensitive-file checks).
    stripped_drive = _DRIVE_PREFIX_RE.sub("", raw_path)
    for segment in stripped_drive.replace("\\", "/").split("/"):
        if segment in ("", ".", ".."):
            continue
        if segment.endswith(".") or segment.endswith(" "):
            return FilesystemValidationResult(
                valid=False,
                reason_code=PolicyReasonCode.INVALID_ARGUMENTS,
                reason="Path components ending in trailing dots or spaces are not permitted",
            )

    try:
        workspace_real = workspace_root.resolve(strict=True)
    except OSError as exc:
        return FilesystemValidationResult(
            valid=False,
            reason_code=PolicyReasonCode.OUT_OF_WORKSPACE,
            reason=f"Workspace root could not be resolved: {exc}",
        )

    candidate = Path(raw_path)
    if not candidate.is_absolute():
        candidate = workspace_real / candidate

    try:
        resolved = candidate.resolve(strict=False)
    except OSError as exc:
        return FilesystemValidationResult(
            valid=False,
            reason_code=PolicyReasonCode.OUT_OF_WORKSPACE,
            reason=f"Path resolution failed: {exc}",
        )

    if not _is_contained(resolved, workspace_real):
        return FilesystemValidationResult(
            valid=False,
            reason_code=PolicyReasonCode.OUT_OF_WORKSPACE,
            reason="Resolved path is outside the authorized workspace",
            in_workspace=False,
        )

    # Inspect every existing component along the un-resolved candidate path
    # to catch symlinks or Windows junctions pointing outside the workspace.
    rel_to_ws: Path | None = None
    try:
        rel_to_ws = resolved.relative_to(workspace_real)
    except ValueError:
        return FilesystemValidationResult(
            valid=False,
            reason_code=PolicyReasonCode.OUT_OF_WORKSPACE,
            reason="Resolved path is outside the workspace",
            in_workspace=False,
        )

    # Walk the raw candidate chain if it sits lexically under workspace_real
    probe = workspace_real
    raw_parts = Path(raw_path).parts
    if not Path(raw_path).is_absolute():
        for part in raw_parts:
            if part in ("", "."):
                continue
            probe = probe / part
            if _is_reparse_or_symlink(probe):
                try:
                    link_target = probe.resolve(strict=True)
                except OSError:
                    return FilesystemValidationResult(
                        valid=False,
                        reason_code=PolicyReasonCode.SYMLINK_ESCAPE,
                        reason="Unresolvable symlink or junction inside path",
                        in_workspace=False,
                    )
                if not _is_contained(link_target, workspace_real):
                    return FilesystemValidationResult(
                        valid=False,
                        reason_code=PolicyReasonCode.SYMLINK_ESCAPE,
                        reason="Symlink or junction escapes the authorized workspace",
                        in_workspace=False,
                    )
    else:
        # Also check the resolved parent chain for symlinks if an absolute path was given.
        for parent in [candidate, *candidate.parents]:
            if _is_contained(parent, workspace_real) and _is_reparse_or_symlink(parent):
                try:
                    link_target = parent.resolve(strict=True)
                except OSError:
                    return FilesystemValidationResult(
                        valid=False,
                        reason_code=PolicyReasonCode.SYMLINK_ESCAPE,
                        reason="Unresolvable symlink or junction inside path",
                        in_workspace=False,
                    )
                if not _is_contained(link_target, workspace_real):
                    return FilesystemValidationResult(
                        valid=False,
                        reason_code=PolicyReasonCode.SYMLINK_ESCAPE,
                        reason="Symlink or junction escapes the authorized workspace",
                        in_workspace=False,
                    )
            if os.path.normcase(str(parent)) == os.path.normcase(str(workspace_real)):
                break

    rel_posix = rel_to_ws.as_posix()
    if _matches_sensitive_pattern(rel_posix, rel_to_ws.parts, sensitive_patterns):
        return FilesystemValidationResult(
            valid=False,
            resolved_path=resolved,
            reason_code=PolicyReasonCode.SENSITIVE_PATH,
            reason="Target matches a protected sensitive file or directory pattern",
            in_workspace=True,
            matches_sensitive_path=True,
        )

    return FilesystemValidationResult(
        valid=True,
        resolved_path=resolved,
        in_workspace=True,
        matches_sensitive_path=False,
    )
