"""Restricted, handle-verified filesystem read executor (`fs_read` only)."""

from __future__ import annotations

import os
import secrets
import stat
import sys
import time
from pathlib import Path

from sentinel_v4.models import (
    ExecutionResult,
    ExecutionStatus,
    PolicyReasonCode,
    SandboxProfile,
    ToolCallRequest,
)
from sentinel_v4.validators.filesystem import (
    DEFAULT_SENSITIVE_PATTERNS,
    _is_contained,
    _is_reparse_or_symlink,
    _matches_sensitive_pattern,
    validate_filesystem_path,
)

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes
    import msvcrt

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _GetFinalPathNameByHandleW = _kernel32.GetFinalPathNameByHandleW
    _GetFinalPathNameByHandleW.argtypes = [
        wintypes.HANDLE,
        wintypes.LPWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    _GetFinalPathNameByHandleW.restype = wintypes.DWORD


def _win32_final_path_from_fd(fd: int) -> Path:
    """Resolve the kernel-verified canonical path of an already-opened file descriptor."""
    handle = msvcrt.get_osfhandle(fd)
    buf_len = 1024
    for _ in range(4):
        buf = ctypes.create_unicode_buffer(buf_len)
        res = _GetFinalPathNameByHandleW(handle, buf, buf_len, 0)
        if res == 0:
            raise OSError("Unable to resolve final path from handle")
        if res < buf_len:
            raw = buf.value
            if raw.startswith("\\\\?\\UNC\\"):
                raise OSError("UNC final path is not permitted")
            if raw.startswith("\\\\?\\"):
                raw = raw[4:]
            return Path(raw)
        buf_len = res + 1
    raise OSError("Final path buffer exceeded")


def _open_verified_posix(
    workspace_real: Path,
    rel_parts: tuple[str, ...],
) -> int:
    """Traverse from workspace_root using O_NOFOLLOW + dir_fd to prevent TOCTOU."""
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_directory = getattr(os, "O_DIRECTORY", 0)
    dir_fd = os.open(workspace_real, os.O_RDONLY | o_nofollow | o_directory)
    try:
        for part in rel_parts[:-1]:
            next_fd = os.open(part, os.O_RDONLY | o_nofollow | o_directory, dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = next_fd
        return os.open(rel_parts[-1], os.O_RDONLY | o_nofollow, dir_fd=dir_fd)
    finally:
        os.close(dir_fd)


class RestrictedFileReadExecutor:
    """Executes `fs_read` strictly inside workspace_root with handle verification."""

    def __init__(
        self,
        max_file_bytes: int = 65536,
        sensitive_patterns: tuple[str, ...] = DEFAULT_SENSITIVE_PATTERNS,
    ) -> None:
        if max_file_bytes <= 0:
            raise ValueError("max_file_bytes must be positive")
        self._max_file_bytes = max_file_bytes
        self._sensitive_patterns = sensitive_patterns

    def execute(
        self,
        request: ToolCallRequest,
        sandbox: SandboxProfile,
    ) -> ExecutionResult:
        start = time.perf_counter()

        if request.proposal.tool_name != "fs_read":
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.BLOCKED,
                error="RestrictedFileReadExecutor supports only 'fs_read'",
                sandbox_used=sandbox,
            )

        raw_path = request.proposal.arguments.get("path")
        workspace_root = request.session.workspace_root

        # Re-validate at execution time (never trust prior validation alone).
        val = validate_filesystem_path(
            raw_path,
            workspace_root,
            sensitive_patterns=self._sensitive_patterns,
        )
        if not val.valid or val.resolved_path is None:
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.BLOCKED,
                error=val.reason or "Filesystem path validation failed",
                sandbox_used=sandbox,
            )

        try:
            workspace_real = workspace_root.resolve(strict=True)
            rel_parts = val.resolved_path.relative_to(workspace_real).parts
        except (OSError, ValueError):
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.BLOCKED,
                error="Target path could not be contained within workspace",
                sandbox_used=sandbox,
            )

        if not rel_parts:
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.ERROR,
                error="Cannot read workspace root directory as a file",
                sandbox_used=sandbox,
            )

        fd: int | None = None
        try:
            if sys.platform == "win32":
                flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
                fd = os.open(val.resolved_path, flags)
                # Verify the actually opened kernel handle, not just the path string.
                final_path = _win32_final_path_from_fd(fd)
                if not _is_contained(final_path, workspace_real):
                    return ExecutionResult(
                        request_id=request.request_id,
                        status=ExecutionStatus.BLOCKED,
                        error="Opened file handle escaped authorized workspace",
                        sandbox_used=sandbox,
                    )
                rel_final = final_path.relative_to(workspace_real)
                if _matches_sensitive_pattern(
                    rel_final.as_posix(),
                    rel_final.parts,
                    self._sensitive_patterns,
                ):
                    return ExecutionResult(
                        request_id=request.request_id,
                        status=ExecutionStatus.BLOCKED,
                        error=PolicyReasonCode.SENSITIVE_PATH.value,
                        sandbox_used=sandbox,
                    )
            else:
                fd = _open_verified_posix(workspace_real, rel_parts)

            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return ExecutionResult(
                    request_id=request.request_id,
                    status=ExecutionStatus.ERROR,
                    error="Target is not a regular file",
                    sandbox_used=sandbox,
                )

            if st.st_size > self._max_file_bytes:
                return ExecutionResult(
                    request_id=request.request_id,
                    status=ExecutionStatus.BLOCKED,
                    error=f"File exceeds maximum allowed read size ({self._max_file_bytes} bytes)",
                    sandbox_used=sandbox,
                )

            data = os.read(fd, self._max_file_bytes + 1)
            if len(data) > self._max_file_bytes:
                return ExecutionResult(
                    request_id=request.request_id,
                    status=ExecutionStatus.BLOCKED,
                    error=f"File exceeds maximum allowed read size ({self._max_file_bytes} bytes)",
                    sandbox_used=sandbox,
                )

            text = data.decode("utf-8")
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.SUCCESS,
                output=text,
                duration_ms=elapsed_ms,
                sandbox_used=sandbox,
            )

        except UnicodeDecodeError:
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.ERROR,
                error="File is not valid UTF-8 text",
                sandbox_used=sandbox,
            )
        except FileNotFoundError:
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.ERROR,
                error="Requested file does not exist",
                sandbox_used=sandbox,
            )
        except IsADirectoryError:
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.ERROR,
                error="Target is a directory, not a regular file",
                sandbox_used=sandbox,
            )
        except OSError:
            # Never leak host paths, errno details, or tracebacks to the agent.
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.ERROR,
                error="Filesystem read operation failed",
                sandbox_used=sandbox,
            )
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass


def _open_dir_verified_posix(
    workspace_real: Path,
    dir_parts: tuple[str, ...],
) -> int:
    """Traverse parent directories from workspace_root using O_NOFOLLOW | O_DIRECTORY."""
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_directory = getattr(os, "O_DIRECTORY", 0)
    dir_fd = os.open(workspace_real, os.O_RDONLY | o_nofollow | o_directory)
    try:
        for part in dir_parts:
            next_fd = os.open(part, os.O_RDONLY | o_nofollow | o_directory, dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = next_fd
        return dir_fd
    except Exception:
        os.close(dir_fd)
        raise


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(data):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("Short write on temporary file")
        written += n


class RestrictedFileWriteExecutor:
    """Executes `fs_write` strictly inside workspace_root using atomic temp-file replacement."""

    def __init__(
        self,
        max_write_bytes: int = 65536,
        sensitive_patterns: tuple[str, ...] = DEFAULT_SENSITIVE_PATTERNS,
    ) -> None:
        if max_write_bytes <= 0:
            raise ValueError("max_write_bytes must be positive")
        self._max_write_bytes = max_write_bytes
        self._sensitive_patterns = sensitive_patterns

    def _validate_existing_target(self, target: Path, *, dir_fd: int | None = None) -> str | None:
        """Return an error string if target exists and is not a regular file."""
        try:
            st = os.lstat(target.name if dir_fd is not None else target, dir_fd=dir_fd)
        except FileNotFoundError:
            return None
        except OSError:
            return "Unable to inspect existing destination"

        if stat.S_ISLNK(st.st_mode):
            return "Destination is a symbolic link"
        file_attrs = getattr(st, "st_file_attributes", 0)
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        if file_attrs & reparse_flag:
            return "Destination is a Windows reparse point or junction"
        if stat.S_ISDIR(st.st_mode):
            return "Destination is a directory, not a regular file"
        if not stat.S_ISREG(st.st_mode):
            return "Destination is not a regular file"
        return None

    def execute(
        self,
        request: ToolCallRequest,
        sandbox: SandboxProfile,
    ) -> ExecutionResult:
        start = time.perf_counter()

        if request.proposal.tool_name != "fs_write":
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.BLOCKED,
                error="RestrictedFileWriteExecutor supports only 'fs_write'",
                sandbox_used=sandbox,
            )

        raw_path = request.proposal.arguments.get("path")
        content = request.proposal.arguments.get("content")
        if not isinstance(content, str):
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.BLOCKED,
                error="Content must be a UTF-8 string",
                sandbox_used=sandbox,
            )

        try:
            content_bytes = content.encode("utf-8", errors="strict")
        except UnicodeEncodeError:
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.BLOCKED,
                error="Content contains invalid UTF-8 / lone surrogate characters",
                sandbox_used=sandbox,
            )

        if len(content_bytes) > self._max_write_bytes:
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.BLOCKED,
                error=f"Content exceeds maximum allowed write size ({self._max_write_bytes} bytes)",
                sandbox_used=sandbox,
            )

        workspace_root = request.session.workspace_root
        val = validate_filesystem_path(
            raw_path,
            workspace_root,
            sensitive_patterns=self._sensitive_patterns,
        )
        if not val.valid or val.resolved_path is None:
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.BLOCKED,
                error=val.reason or "Filesystem path validation failed",
                sandbox_used=sandbox,
            )

        try:
            workspace_real = workspace_root.resolve(strict=True)
            rel_parts = val.resolved_path.relative_to(workspace_real).parts
        except (OSError, ValueError):
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.BLOCKED,
                error="Target path could not be contained within workspace",
                sandbox_used=sandbox,
            )

        if not rel_parts:
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.ERROR,
                error="Cannot overwrite workspace root directory",
                sandbox_used=sandbox,
            )

        dest = val.resolved_path
        parent = dest.parent

        # Do not create arbitrary parent directories; parent must exist inside workspace.
        if not parent.exists() or not parent.is_dir():
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.ERROR,
                error="Destination parent directory does not exist",
                sandbox_used=sandbox,
            )
        if _is_reparse_or_symlink(parent):
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.BLOCKED,
                error="Destination parent directory is a symlink or reparse point",
                sandbox_used=sandbox,
            )

        if sys.platform == "win32":
            return self._execute_win32(
                request=request,
                sandbox=sandbox,
                workspace_real=workspace_real,
                parent=parent,
                dest=dest,
                content_bytes=content_bytes,
                start=start,
            )
        return self._execute_posix(
            request=request,
            sandbox=sandbox,
            workspace_real=workspace_real,
            rel_parts=rel_parts,
            content_bytes=content_bytes,
            start=start,
        )

    def _execute_win32(
        self,
        *,
        request: ToolCallRequest,
        sandbox: SandboxProfile,
        workspace_real: Path,
        parent: Path,
        dest: Path,
        content_bytes: bytes,
        start: float,
    ) -> ExecutionResult:
        tmp_name = f".sentinel_tmp_{secrets.token_hex(12)}"
        tmp_path = parent / tmp_name
        tmp_fd: int | None = None
        verify_fd: int | None = None
        replaced = False

        try:
            # 1. Check existing destination before creating temp file.
            target_err = self._validate_existing_target(dest)
            if target_err is not None:
                return ExecutionResult(
                    request_id=request.request_id,
                    status=ExecutionStatus.BLOCKED,
                    error=target_err,
                    sandbox_used=sandbox,
                )

            # 2. Verify parent containment immediately before temp creation.
            if _is_reparse_or_symlink(parent) or not _is_contained(
                parent.resolve(strict=True),
                workspace_real,
            ):
                return ExecutionResult(
                    request_id=request.request_id,
                    status=ExecutionStatus.BLOCKED,
                    error="Parent directory failed containment check",
                    sandbox_used=sandbox,
                )

            # 3. Exclusive creation of temporary file in verified parent directory.
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
            tmp_fd = os.open(tmp_path, flags, 0o600)

            # Verify opened temp handle is inside workspace_real.
            tmp_final = _win32_final_path_from_fd(tmp_fd)
            if not _is_contained(tmp_final, workspace_real):
                return ExecutionResult(
                    request_id=request.request_id,
                    status=ExecutionStatus.BLOCKED,
                    error="Temporary file handle escaped authorized workspace",
                    sandbox_used=sandbox,
                )

            # 4. Write complete content and fsync.
            _write_all(tmp_fd, content_bytes)
            os.fsync(tmp_fd)
            os.close(tmp_fd)
            tmp_fd = None

            # 5. Revalidate destination and parent immediately before atomic replacement.
            if _is_reparse_or_symlink(parent) or not _is_contained(
                parent.resolve(strict=True),
                workspace_real,
            ):
                return ExecutionResult(
                    request_id=request.request_id,
                    status=ExecutionStatus.BLOCKED,
                    error="Parent directory changed before replacement",
                    sandbox_used=sandbox,
                )
            target_err = self._validate_existing_target(dest)
            if target_err is not None:
                return ExecutionResult(
                    request_id=request.request_id,
                    status=ExecutionStatus.BLOCKED,
                    error=target_err,
                    sandbox_used=sandbox,
                )

            # 6. Atomic replacement.
            os.replace(tmp_path, dest)
            replaced = True

            # 7. Verify resulting file handle remains inside workspace and is a regular file.
            verify_flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
            verify_fd = os.open(dest, verify_flags)
            final_dest = _win32_final_path_from_fd(verify_fd)
            if not _is_contained(final_dest, workspace_real):
                return ExecutionResult(
                    request_id=request.request_id,
                    status=ExecutionStatus.BLOCKED,
                    error="Resulting file escaped workspace after replacement",
                    sandbox_used=sandbox,
                )
            rel_final = final_dest.relative_to(workspace_real)
            if _matches_sensitive_pattern(
                rel_final.as_posix(),
                rel_final.parts,
                self._sensitive_patterns,
            ):
                return ExecutionResult(
                    request_id=request.request_id,
                    status=ExecutionStatus.BLOCKED,
                    error=PolicyReasonCode.SENSITIVE_PATH.value,
                    sandbox_used=sandbox,
                )
            if not stat.S_ISREG(os.fstat(verify_fd).st_mode):
                return ExecutionResult(
                    request_id=request.request_id,
                    status=ExecutionStatus.ERROR,
                    error="Resulting destination is not a regular file",
                    sandbox_used=sandbox,
                )

            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.SUCCESS,
                output={"bytes_written": len(content_bytes)},
                duration_ms=elapsed_ms,
                sandbox_used=sandbox,
            )

        except OSError:
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.ERROR,
                error="Filesystem write operation failed",
                sandbox_used=sandbox,
            )
        finally:
            if tmp_fd is not None:
                try:
                    os.close(tmp_fd)
                except OSError:
                    pass
            if verify_fd is not None:
                try:
                    os.close(verify_fd)
                except OSError:
                    pass
            if not replaced:
                try:
                    if tmp_path.exists() or tmp_path.is_symlink():
                        tmp_path.unlink()
                except OSError:
                    pass

    def _execute_posix(
        self,
        *,
        request: ToolCallRequest,
        sandbox: SandboxProfile,
        workspace_real: Path,
        rel_parts: tuple[str, ...],
        content_bytes: bytes,
        start: float,
    ) -> ExecutionResult:
        dir_fd: int | None = None
        tmp_fd: int | None = None
        verify_fd: int | None = None
        tmp_name = f".sentinel_tmp_{secrets.token_hex(12)}"
        dest_name = rel_parts[-1]
        replaced = False
        o_nofollow = getattr(os, "O_NOFOLLOW", 0)

        try:
            dir_fd = _open_dir_verified_posix(workspace_real, rel_parts[:-1])
            target_err = self._validate_existing_target(Path(dest_name), dir_fd=dir_fd)
            if target_err is not None:
                return ExecutionResult(
                    request_id=request.request_id,
                    status=ExecutionStatus.BLOCKED,
                    error=target_err,
                    sandbox_used=sandbox,
                )

            tmp_fd = os.open(
                tmp_name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nofollow,
                0o600,
                dir_fd=dir_fd,
            )
            _write_all(tmp_fd, content_bytes)
            os.fsync(tmp_fd)
            os.close(tmp_fd)
            tmp_fd = None

            target_err = self._validate_existing_target(Path(dest_name), dir_fd=dir_fd)
            if target_err is not None:
                return ExecutionResult(
                    request_id=request.request_id,
                    status=ExecutionStatus.BLOCKED,
                    error=target_err,
                    sandbox_used=sandbox,
                )

            os.replace(tmp_name, dest_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            replaced = True
            if hasattr(os, "fsync"):
                os.fsync(dir_fd)

            verify_fd = os.open(dest_name, os.O_RDONLY | o_nofollow, dir_fd=dir_fd)
            if not stat.S_ISREG(os.fstat(verify_fd).st_mode):
                return ExecutionResult(
                    request_id=request.request_id,
                    status=ExecutionStatus.ERROR,
                    error="Resulting destination is not a regular file",
                    sandbox_used=sandbox,
                )

            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.SUCCESS,
                output={"bytes_written": len(content_bytes)},
                duration_ms=elapsed_ms,
                sandbox_used=sandbox,
            )

        except OSError:
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.ERROR,
                error="Filesystem write operation failed",
                sandbox_used=sandbox,
            )
        finally:
            if tmp_fd is not None:
                try:
                    os.close(tmp_fd)
                except OSError:
                    pass
            if verify_fd is not None:
                try:
                    os.close(verify_fd)
                except OSError:
                    pass
            if dir_fd is not None:
                if not replaced:
                    try:
                        os.unlink(tmp_name, dir_fd=dir_fd)
                    except OSError:
                        pass
                try:
                    os.close(dir_fd)
                except OSError:
                    pass
