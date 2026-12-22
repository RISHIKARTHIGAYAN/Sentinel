"""Windows DACL helpers for Sentinel V4 private files and directories."""

from __future__ import annotations

import ctypes
from functools import lru_cache
import msvcrt
import os
from pathlib import Path

_SDDL_REVISION_1 = 1
_SE_FILE_OBJECT = 1
_OWNER_SECURITY_INFORMATION = 0x00000001
_DACL_SECURITY_INFORMATION = 0x00000004
_PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
_ERROR_SUCCESS = 0

_SE_DACL_PRESENT = 0x0004
_SE_DACL_PROTECTED = 0x1000

_ACCESS_ALLOWED_ACE_TYPE = 0
_ACCESS_DENIED_ACE_TYPE = 1
_OBJECT_INHERIT_ACE = 0x01
_CONTAINER_INHERIT_ACE = 0x02
_INHERITED_ACE = 0x10

_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
_FILE_NAME_NORMALIZED = 0
_FILE_ATTRIBUTE_TAG_INFO_CLASS = 9

_FILE_ALL_ACCESS = 0x001F01FF
_GENERIC_ALL = 0x10000000

_LOCAL_SYSTEM_SID = "S-1-5-18"
_ADMINISTRATORS_SID = "S-1-5-32-544"

_TOKEN_QUERY = 0x0008
_TOKEN_USER_INFORMATION_CLASS = 1

_advapi32 = None
_kernel32 = None


class WindowsAclError(RuntimeError):
    """Raised when a Windows DACL cannot be applied or verified."""


class _AclSizeInformation(ctypes.Structure):
    _fields_ = [
        ("AceCount", ctypes.c_uint32),
        ("AclBytesInUse", ctypes.c_uint32),
        ("AclBytesFree", ctypes.c_uint32),
    ]


class _AceHeader(ctypes.Structure):
    _fields_ = [
        ("AceType", ctypes.c_ubyte),
        ("AceFlags", ctypes.c_ubyte),
        ("AceSize", ctypes.c_ushort),
    ]


class _SidAndAttributes(ctypes.Structure):
    _fields_ = [
        ("Sid", ctypes.c_void_p),
        ("Attributes", ctypes.c_uint32),
    ]


class _TokenUser(ctypes.Structure):
    _fields_ = [("User", _SidAndAttributes)]


class _FileAttributeTagInfo(ctypes.Structure):
    _fields_ = [
        ("FileAttributes", ctypes.c_uint32),
        ("ReparseTag", ctypes.c_uint32),
    ]


def _load_libraries():
    global _advapi32, _kernel32
    if _advapi32 is None or _kernel32 is None:
        if os.name != "nt":
            raise WindowsAclError("Windows ACL operations require Windows")
        _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        _configure_prototypes(_advapi32, _kernel32)
    return _advapi32, _kernel32


def _configure_prototypes(advapi32, kernel32) -> None:
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_uint32),
    ]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = ctypes.c_int

    advapi32.GetSecurityDescriptorDacl.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_int),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_int),
    ]
    advapi32.GetSecurityDescriptorDacl.restype = ctypes.c_int

    advapi32.GetSecurityDescriptorControl.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_uint16),
        ctypes.POINTER(ctypes.c_uint32),
    ]
    advapi32.GetSecurityDescriptorControl.restype = ctypes.c_int

    advapi32.GetAclInformation.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_int,
    ]
    advapi32.GetAclInformation.restype = ctypes.c_int

    advapi32.GetAce.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetAce.restype = ctypes.c_int

    advapi32.SetNamedSecurityInfoW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_int,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    advapi32.SetNamedSecurityInfoW.restype = ctypes.c_uint32

    advapi32.GetNamedSecurityInfoW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_int,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetNamedSecurityInfoW.restype = ctypes.c_uint32

    advapi32.GetSecurityInfo.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetSecurityInfo.restype = ctypes.c_uint32

    advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.ConvertSidToStringSidW.restype = ctypes.c_int

    advapi32.OpenProcessToken.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.OpenProcessToken.restype = ctypes.c_int

    advapi32.GetTokenInformation.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    advapi32.GetTokenInformation.restype = ctypes.c_int

    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    kernel32.GetFileInformationByHandleEx.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_uint32,
    ]
    kernel32.GetFileInformationByHandleEx.restype = ctypes.c_int
    kernel32.GetFinalPathNameByHandleW.argtypes = [
        ctypes.c_void_p,
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
    ]
    kernel32.GetFinalPathNameByHandleW.restype = ctypes.c_uint32


def _normalize_path(value: str | Path) -> str:
    text = os.fspath(value).strip()
    if text.startswith("\\\\?\\UNC\\"):
        text = "\\\\" + text[8:]
    elif text.startswith("\\\\?\\"):
        text = text[4:]
    return os.path.normcase(os.path.abspath(text))


def _is_reparse_point(path: Path) -> bool:
    if path.is_symlink():
        return True
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise WindowsAclError("Unable to inspect path metadata") from exc
    return bool(getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)


def _assert_no_reparse_chain(path: Path) -> None:
    candidate = Path(os.path.abspath(os.fspath(path)))
    if (candidate.exists() or candidate.is_symlink()) and _is_reparse_point(candidate):
        raise WindowsAclError("Refusing symlink or reparse-point path")
    for ancestor in candidate.parents:
        if (ancestor.exists() or ancestor.is_symlink()) and _is_reparse_point(ancestor):
            raise WindowsAclError("Refusing path under symlink or reparse-point ancestor")


def _sid_to_string(sid: ctypes.c_void_p) -> str:
    advapi32, kernel32 = _load_libraries()
    if not sid.value:
        raise WindowsAclError("Security descriptor is missing a SID")
    output = ctypes.c_void_p()
    if not advapi32.ConvertSidToStringSidW(sid, ctypes.byref(output)):
        raise WindowsAclError("Unable to convert a Windows SID to text")
    try:
        return ctypes.wstring_at(output.value)
    finally:
        kernel32.LocalFree(output)


@lru_cache(maxsize=1)
def current_user_sid() -> str:
    advapi32, kernel32 = _load_libraries()
    token = ctypes.c_void_p()
    if not advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)
    ):
        raise WindowsAclError("Unable to open the current process token")
    try:
        size = ctypes.c_uint32(0)
        advapi32.GetTokenInformation(
            token, _TOKEN_USER_INFORMATION_CLASS, None, 0, ctypes.byref(size)
        )
        if size.value <= 0:
            raise WindowsAclError("Unable to size the current process token")
        buffer = ctypes.create_string_buffer(size.value)
        if not advapi32.GetTokenInformation(
            token,
            _TOKEN_USER_INFORMATION_CLASS,
            ctypes.cast(buffer, ctypes.c_void_p),
            size.value,
            ctypes.byref(size),
        ):
            raise WindowsAclError("Unable to read the current process token")
        token_user = ctypes.cast(buffer, ctypes.POINTER(_TokenUser)).contents
        return _sid_to_string(ctypes.c_void_p(token_user.User.Sid))
    finally:
        kernel32.CloseHandle(token)


def _sddl_for(kind: str, sid: str) -> str:
    if kind == "directory":
        return (
            f"D:P(A;OICI;FA;;;{sid})"
            f"(A;OICI;FA;;;{_LOCAL_SYSTEM_SID})"
            f"(A;OICI;FA;;;{_ADMINISTRATORS_SID})"
        )
    return (
        f"D:P(A;;FA;;;{sid})"
        f"(A;;FA;;;{_LOCAL_SYSTEM_SID})"
        f"(A;;FA;;;{_ADMINISTRATORS_SID})"
    )


def _security_descriptor_from_sddl(sddl: str) -> ctypes.c_void_p:
    advapi32, _ = _load_libraries()
    descriptor = ctypes.c_void_p()
    size = ctypes.c_uint32(0)
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl,
        _SDDL_REVISION_1,
        ctypes.byref(descriptor),
        ctypes.byref(size),
    ):
        raise WindowsAclError("Unable to build a Windows security descriptor")
    return descriptor


def _get_dacl(descriptor: ctypes.c_void_p) -> ctypes.c_void_p:
    advapi32, _ = _load_libraries()
    present = ctypes.c_int(0)
    dacl = ctypes.c_void_p()
    defaulted = ctypes.c_int(0)
    if not advapi32.GetSecurityDescriptorDacl(
        descriptor,
        ctypes.byref(present),
        ctypes.byref(dacl),
        ctypes.byref(defaulted),
    ):
        raise WindowsAclError("Unable to read the security descriptor DACL")
    if not present.value or not dacl.value:
        raise WindowsAclError("Security descriptor does not contain a DACL")
    return dacl


def _apply_dacl(path: Path, sddl: str) -> None:
    advapi32, kernel32 = _load_libraries()
    descriptor = _security_descriptor_from_sddl(sddl)
    try:
        dacl = _get_dacl(descriptor)
        result = advapi32.SetNamedSecurityInfoW(
            str(path),
            _SE_FILE_OBJECT,
            _DACL_SECURITY_INFORMATION | _PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            dacl,
            None,
        )
        if result != _ERROR_SUCCESS:
            raise WindowsAclError(
                f"Unable to apply a protected Windows DACL (error {result})"
            )
    finally:
        kernel32.LocalFree(descriptor)


def _read_security_info_path(
    path: Path,
) -> tuple[ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]:
    advapi32, _ = _load_libraries()
    owner = ctypes.c_void_p()
    dacl = ctypes.c_void_p()
    descriptor = ctypes.c_void_p()
    result = advapi32.GetNamedSecurityInfoW(
        str(path),
        _SE_FILE_OBJECT,
        _OWNER_SECURITY_INFORMATION | _DACL_SECURITY_INFORMATION,
        ctypes.byref(owner),
        None,
        ctypes.byref(dacl),
        None,
        ctypes.byref(descriptor),
    )
    if result != _ERROR_SUCCESS:
        raise WindowsAclError(
            f"Unable to read the Windows security descriptor (error {result})"
        )
    return owner, dacl, descriptor


def _read_security_info_handle(
    handle: int,
) -> tuple[ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]:
    advapi32, _ = _load_libraries()
    owner = ctypes.c_void_p()
    dacl = ctypes.c_void_p()
    descriptor = ctypes.c_void_p()
    result = advapi32.GetSecurityInfo(
        ctypes.c_void_p(handle),
        _SE_FILE_OBJECT,
        _OWNER_SECURITY_INFORMATION | _DACL_SECURITY_INFORMATION,
        ctypes.byref(owner),
        None,
        ctypes.byref(dacl),
        None,
        ctypes.byref(descriptor),
    )
    if result != _ERROR_SUCCESS:
        raise WindowsAclError(
            f"Unable to read the handle security descriptor (error {result})"
        )
    return owner, dacl, descriptor


def _verify_security_descriptor(
    *,
    owner: ctypes.c_void_p,
    dacl: ctypes.c_void_p,
    descriptor: ctypes.c_void_p,
    kind: str,
) -> None:
    advapi32, _ = _load_libraries()
    if not owner.value:
        raise WindowsAclError("Windows security descriptor is missing an owner")
    owner_sid = _sid_to_string(owner)
    allowed = {current_user_sid(), _LOCAL_SYSTEM_SID, _ADMINISTRATORS_SID}
    if owner_sid not in allowed:
        raise WindowsAclError("Windows security descriptor owner is not permitted")

    control = ctypes.c_uint16(0)
    revision = ctypes.c_uint32(0)
    if not advapi32.GetSecurityDescriptorControl(
        descriptor, ctypes.byref(control), ctypes.byref(revision)
    ):
        raise WindowsAclError("Unable to read Windows DACL control flags")
    if not control.value & _SE_DACL_PRESENT:
        raise WindowsAclError("Windows security descriptor has no DACL")
    if not control.value & _SE_DACL_PROTECTED:
        raise WindowsAclError("Windows DACL still inherits permissions")

    if not dacl.value:
        raise WindowsAclError("Windows DACL is missing")

    acl_info = _AclSizeInformation()
    if not advapi32.GetAclInformation(
        dacl,
        ctypes.cast(ctypes.byref(acl_info), ctypes.c_void_p),
        ctypes.sizeof(acl_info),
        2,
    ):
        raise WindowsAclError("Unable to read Windows DACL entries")

    user_sid = current_user_sid()
    found_user_full_control = False
    for index in range(acl_info.AceCount):
        ace = ctypes.c_void_p()
        if not advapi32.GetAce(dacl, index, ctypes.byref(ace)):
            raise WindowsAclError("Unable to read a Windows DACL entry")
        if not ace.value:
            raise WindowsAclError("Windows DACL entry is missing")
        header = ctypes.cast(ace.value, ctypes.POINTER(_AceHeader)).contents
        if header.AceSize < 8:
            raise WindowsAclError("Windows DACL entry is malformed")
        if header.AceType not in (_ACCESS_ALLOWED_ACE_TYPE, _ACCESS_DENIED_ACE_TYPE):
            raise WindowsAclError("Windows DACL contains an unsupported entry type")
        if header.AceFlags & _INHERITED_ACE:
            raise WindowsAclError("Windows DACL contains inherited entries")
        if header.AceType == _ACCESS_DENIED_ACE_TYPE:
            raise WindowsAclError("Windows DACL contains a deny entry")

        mask = ctypes.cast(
            ace.value + 4, ctypes.POINTER(ctypes.c_uint32)
        ).contents.value
        sid = ctypes.c_void_p(ace.value + 8)
        sid_text = _sid_to_string(sid)
        if sid_text not in allowed:
            raise WindowsAclError("Windows DACL grants an unexpected principal")

        if kind == "directory":
            inheritance = header.AceFlags & (
                _OBJECT_INHERIT_ACE | _CONTAINER_INHERIT_ACE
            )
            if inheritance != (_OBJECT_INHERIT_ACE | _CONTAINER_INHERIT_ACE):
                raise WindowsAclError(
                    "Windows directory DACL is missing inheritance flags"
                )

        if sid_text == user_sid and (
            mask & _GENERIC_ALL or (mask & _FILE_ALL_ACCESS) == _FILE_ALL_ACCESS
        ):
            found_user_full_control = True

    if not found_user_full_control:
        raise WindowsAclError("Windows DACL does not grant the current user full control")


def verify_directory(path: Path) -> None:
    """Verify that a directory has a protected, restricted Windows DACL."""
    if os.name != "nt":
        return
    target = Path(path)
    _assert_no_reparse_chain(target)
    if not target.is_dir():
        raise WindowsAclError("Expected a directory for Windows DACL verification")
    owner, dacl, descriptor = _read_security_info_path(target)
    kernel32 = _load_libraries()[1]
    try:
        _verify_security_descriptor(
            owner=owner,
            dacl=dacl,
            descriptor=descriptor,
            kind="directory",
        )
    finally:
        kernel32.LocalFree(descriptor)


def verify_file(path: Path) -> None:
    """Verify that a file has a protected, restricted Windows DACL."""
    if os.name != "nt":
        return
    target = Path(path)
    if _is_reparse_point(target):
        raise WindowsAclError("Refusing symlink or reparse-point file")
    if not target.is_file():
        raise WindowsAclError("Expected a file for Windows DACL verification")
    owner, dacl, descriptor = _read_security_info_path(target)
    kernel32 = _load_libraries()[1]
    try:
        _verify_security_descriptor(
            owner=owner,
            dacl=dacl,
            descriptor=descriptor,
            kind="file",
        )
    finally:
        kernel32.LocalFree(descriptor)


def verify_opened_handle(fd: int, expected_path: Path) -> None:
    """Bind an open Windows file handle to its expected path and verify its DACL."""
    if os.name != "nt":
        return
    kernel32 = _load_libraries()[1]
    handle = msvcrt.get_osfhandle(fd)
    if handle == -1:
        raise WindowsAclError("Unable to obtain the open Windows file handle")

    tag_info = _FileAttributeTagInfo()
    if not kernel32.GetFileInformationByHandleEx(
        ctypes.c_void_p(handle),
        _FILE_ATTRIBUTE_TAG_INFO_CLASS,
        ctypes.cast(ctypes.byref(tag_info), ctypes.c_void_p),
        ctypes.sizeof(tag_info),
    ):
        raise WindowsAclError("Unable to inspect the open Windows file handle")
    if tag_info.FileAttributes & _FILE_ATTRIBUTE_REPARSE_POINT:
        raise WindowsAclError("Refusing an open reparse-point file")

    buffer = ctypes.create_unicode_buffer(32768)
    length = kernel32.GetFinalPathNameByHandleW(
        ctypes.c_void_p(handle),
        ctypes.cast(buffer, ctypes.c_wchar_p),
        len(buffer),
        _FILE_NAME_NORMALIZED,
    )
    if length == 0 or length >= len(buffer):
        raise WindowsAclError("Unable to resolve the open Windows file path")
    if _normalize_path(buffer.value) != _normalize_path(expected_path):
        raise WindowsAclError("Open Windows file handle does not match the expected path")

    owner, dacl, descriptor = _read_security_info_handle(handle)
    try:
        _verify_security_descriptor(
            owner=owner,
            dacl=dacl,
            descriptor=descriptor,
            kind="file",
        )
    finally:
        kernel32.LocalFree(descriptor)


def secure_directory(path: Path) -> None:
    """Create (if needed) and apply a protected DACL to a private directory."""
    if os.name != "nt":
        return
    target = Path(path)
    absolute = Path(os.path.abspath(os.fspath(target)))
    if absolute == Path.cwd().resolve():
        raise WindowsAclError("Refusing to replace the DACL of the current working directory")
    if absolute.parent == absolute:
        raise WindowsAclError("Refusing to replace the DACL of a filesystem root")
    _assert_no_reparse_chain(absolute)
    absolute.mkdir(parents=True, exist_ok=True)
    _assert_no_reparse_chain(absolute)
    if not absolute.is_dir():
        raise WindowsAclError("Expected a directory for Windows DACL hardening")
    try:
        _apply_dacl(absolute, _sddl_for("directory", current_user_sid()))
    except WindowsAclError:
        raise
    except Exception as exc:
        raise WindowsAclError("Unable to apply a protected Windows DACL") from exc
    verify_directory(absolute)


def secure_installation_root(path: Path) -> None:
    """Harden the SentinelV4 installation root without touching unrelated data.

    The root receives a protected DACL granting only the current operator,
    ``SYSTEM``, and ``Administrators``. Protected child DACLs are not weakened
    because they no longer inherit from the root.
    """
    if os.name != "nt":
        return
    target = Path(os.path.abspath(os.fspath(path)))
    if target.parent == target:
        raise WindowsAclError("Refusing to replace the DACL of a filesystem root")
    if target == Path.cwd().resolve():
        raise WindowsAclError(
            "Refusing to replace the DACL of the current working directory"
        )
    if target.name.lower() != "sentinelv4":
        raise WindowsAclError("Refusing to harden an unexpected installation root")
    secure_directory(target)


def secure_file(path: Path) -> None:
    """Apply a protected DACL to a private file, then verify it."""
    if os.name != "nt":
        return
    target = Path(path)
    if _is_reparse_point(target):
        raise WindowsAclError("Refusing symlink or reparse-point file")
    if not target.is_file():
        raise WindowsAclError("Expected a file for Windows DACL hardening")
    try:
        _apply_dacl(target, _sddl_for("file", current_user_sid()))
    except WindowsAclError:
        raise
    except Exception as exc:
        raise WindowsAclError("Unable to apply a protected Windows DACL") from exc
    verify_file(target)


def secure_database_files(db_path: Path, *, secure_parent: bool = True) -> None:
    """Secure a SQLite database and any existing sidecar files.

    ``secure_parent=False`` hardens only existing database files and never
    rewrites the DACL or mode of an operator-supplied parent directory.
    """
    database_path = Path(os.path.abspath(os.fspath(db_path)))
    parent = database_path.parent
    candidates = (
        database_path,
        Path(f"{database_path}-wal"),
        Path(f"{database_path}-shm"),
        Path(f"{database_path}-journal"),
    )
    if os.name != "nt":
        if secure_parent:
            parent.mkdir(parents=True, exist_ok=True)
            _assert_no_reparse_chain(parent)
            try:
                os.chmod(parent, 0o700)
            except OSError as exc:
                raise WindowsAclError(
                    "Unable to apply a private database directory mode"
                ) from exc
        for candidate in candidates:
            if not candidate.exists() and not candidate.is_symlink():
                continue
            if _is_reparse_point(candidate):
                raise WindowsAclError(
                    "Refusing symlink or reparse-point database file"
                )
            if not candidate.exists():
                continue
            try:
                os.chmod(candidate, 0o600)
            except OSError as exc:
                raise WindowsAclError(
                    "Unable to apply a private database file mode"
                ) from exc
        return
    if parent == Path.cwd().resolve():
        raise WindowsAclError(
            "Database path must be inside a dedicated data directory, not the current working directory"
        )
    if secure_parent:
        secure_directory(parent)
    for candidate in candidates:
        if not candidate.exists() and not candidate.is_symlink():
            continue
        if _is_reparse_point(candidate):
            raise WindowsAclError(
                "Refusing symlink or reparse-point database file"
            )
        if candidate.exists():
            secure_file(candidate)
