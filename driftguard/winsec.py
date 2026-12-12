"""Windows file security (owner and ACL) and attributes, via ctypes.

Imported only on Windows. No third-party packages (no pywin32) needed.
"""

from __future__ import annotations

import ctypes
import hashlib
from ctypes import wintypes
from typing import Dict, Optional, Tuple

SE_FILE_OBJECT = 1
OWNER_SECURITY_INFORMATION = 0x1
DACL_SECURITY_INFORMATION = 0x4
SDDL_REVISION_1 = 1

# st_file_attributes bits that matter for integrity (ARCHIVE is left out on
# purpose: backup tools flip it all the time).
ATTRIBUTES = [
    (0x0001, "R"),  # read-only
    (0x0002, "H"),  # hidden
    (0x0004, "S"),  # system
    (0x0800, "C"),  # compressed
    (0x4000, "E"),  # encrypted
    (0x1000, "O"),  # offline
    (0x0400, "L"),  # reparse point (symlink, junction, ...)
]
ATTRIBUTE_NAMES = {"R": "read-only", "H": "hidden", "S": "system", "C": "compressed",
                   "E": "encrypted", "O": "offline", "L": "reparse point"}

IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003  # directory junction
IO_REPARSE_TAG_SYMLINK = 0xA000000C

_advapi = ctypes.WinDLL("advapi32", use_last_error=True)
_kernel = ctypes.WinDLL("kernel32", use_last_error=True)

_PVOID = ctypes.c_void_p
_PPVOID = ctypes.POINTER(ctypes.c_void_p)

_GetNamedSecurityInfoW = _advapi.GetNamedSecurityInfoW
_GetNamedSecurityInfoW.argtypes = [wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD,
                                   _PPVOID, _PPVOID, _PPVOID, _PPVOID, _PPVOID]
_GetNamedSecurityInfoW.restype = wintypes.DWORD

_ToSddl = _advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW
_ToSddl.argtypes = [_PVOID, wintypes.DWORD, wintypes.DWORD, _PPVOID, ctypes.POINTER(ctypes.c_ulong)]
_ToSddl.restype = wintypes.BOOL

_SidToString = _advapi.ConvertSidToStringSidW
_SidToString.argtypes = [_PVOID, _PPVOID]
_SidToString.restype = wintypes.BOOL

_LookupAccountSidW = _advapi.LookupAccountSidW
_LookupAccountSidW.argtypes = [wintypes.LPCWSTR, _PVOID, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD),
                               wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD)]
_LookupAccountSidW.restype = wintypes.BOOL

_LocalFree = _kernel.LocalFree
_LocalFree.argtypes = [_PVOID]
_LocalFree.restype = _PVOID

_names: Dict[str, str] = {}


def _long_path(path: str) -> str:
    if len(path) >= 248 and not path.startswith("\\\\?\\"):
        return "\\\\?\\UNC\\" + path[2:] if path.startswith("\\\\") else "\\\\?\\" + path
    return path


def _sid_string(psid) -> str:
    ptr = ctypes.c_void_p()
    if not _SidToString(psid, ctypes.byref(ptr)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.wstring_at(ptr.value)
    finally:
        _LocalFree(ptr)


def account_name(psid) -> str:
    """'NT SERVICE\\TrustedInstaller' for a SID pointer, or the SID string."""
    sid = _sid_string(psid)
    if sid in _names:
        return _names[sid]
    name = ctypes.create_unicode_buffer(256)
    domain = ctypes.create_unicode_buffer(256)
    n_name, n_domain, use = wintypes.DWORD(256), wintypes.DWORD(256), wintypes.DWORD()
    if _LookupAccountSidW(None, psid, name, ctypes.byref(n_name), domain, ctypes.byref(n_domain),
                          ctypes.byref(use)):
        result = f"{domain.value}\\{name.value}" if domain.value else name.value
    else:
        result = sid
    _names[sid] = result
    return result


def security(path: str) -> Tuple[str, str]:
    """Return (owner name, sha256 of the DACL in SDDL form)."""
    owner, dacl, sd = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
    rc = _GetNamedSecurityInfoW(_long_path(path), SE_FILE_OBJECT,
                                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                ctypes.byref(owner), None, ctypes.byref(dacl), None, ctypes.byref(sd))
    if rc != 0:
        raise ctypes.WinError(rc)
    try:
        sddl_ptr, length = ctypes.c_void_p(), ctypes.c_ulong()
        if not _ToSddl(sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION,
                       ctypes.byref(sddl_ptr), ctypes.byref(length)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            sddl = ctypes.wstring_at(sddl_ptr.value)
        finally:
            _LocalFree(sddl_ptr)
        name = account_name(owner.value) if owner.value else "?"
    finally:
        _LocalFree(sd)
    return name, hashlib.sha256(sddl.encode("utf-8")).hexdigest()


def attr_string(attributes: int) -> str:
    return "".join(letter for bit, letter in ATTRIBUTES if attributes & bit)


def describe_attrs(letters: Optional[str]) -> str:
    if not letters:
        return "none"
    return ", ".join(ATTRIBUTE_NAMES.get(c, c) for c in letters)
