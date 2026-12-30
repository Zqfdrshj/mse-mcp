"""Filesystem helpers; access follows the process operating-system permissions."""

import base64
import os
import stat
from pathlib import Path

if os.name == "nt":
    import win32security
    from mse_mcp import windows


def _path(path: str) -> Path:
    return Path(path).expanduser().absolute()


def read_file(path: str, offset: int = 0, max_bytes: int = 131072) -> dict:
    """Read file bytes from a byte offset; preserve binary data via base64."""
    if offset < 0 or not 1 <= max_bytes <= 1048576:
        raise ValueError("offset must be >= 0 and max_bytes between 1 and 1048576")
    target = _path(path)
    with target.open("rb") as stream:
        stream.seek(offset)
        data = stream.read(max_bytes + 1)
        size = os.fstat(stream.fileno()).st_size
    truncated = len(data) > max_bytes
    data = data[:max_bytes]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return {"path": str(target), "offset": offset, "next_offset": offset + len(data),
                "size": size, "truncated": truncated or offset + len(data) < size,
                "encoding": "base64", "content": base64.b64encode(data).decode("ascii")}
    return {"path": str(target), "offset": offset, "next_offset": offset + len(data),
            "size": size, "truncated": truncated or offset + len(data) < size,
            "encoding": "utf-8", "content": text}


def write_file(path: str, content: str, append: bool = False, create_parents: bool = False) -> dict:
    """Write UTF-8 text, optionally appending or creating parents."""
    target = _path(path)
    if create_parents:
        target.parent.mkdir(parents=True, exist_ok=True)
    encoded = content.encode("utf-8")
    with target.open("ab" if append else "wb") as stream:
        stream.write(encoded)
    return {"path": str(target), "bytes_written": len(encoded), "append": append}


def write_file_base64(path: str, content_base64: str, append: bool = False,
                      create_parents: bool = False) -> dict:
    """Write arbitrary bytes supplied as base64."""
    target = _path(path)
    if create_parents:
        target.parent.mkdir(parents=True, exist_ok=True)
    data = base64.b64decode(content_base64, validate=True)
    with target.open("ab" if append else "wb") as stream:
        stream.write(data)
    return {"path": str(target), "bytes_written": len(data), "append": append}


def list_directory(path: str, offset: int = 0, max_entries: int = 200) -> dict:
    """List direct children of a directory with pagination."""
    if offset < 0 or not 1 <= max_entries <= 1000:
        raise ValueError("offset must be >= 0 and max_entries between 1 and 1000")
    target = _path(path)
    with os.scandir(target) as scan:
        names = sorted((entry.name for entry in scan))
    entries = []
    for name in names[offset:offset + max_entries]:
        child = target / name
        info = child.lstat()
        kind = ("symlink" if stat.S_ISLNK(info.st_mode) else
                "directory" if stat.S_ISDIR(info.st_mode) else
                "file" if stat.S_ISREG(info.st_mode) else "other")
        entries.append({"name": name, "type": kind, "size": info.st_size,
                        "mode": None if os.name == "nt" else oct(stat.S_IMODE(info.st_mode))})
    return {"path": str(target), "total": len(names), "offset": offset,
            "next_offset": offset + len(entries), "entries": entries,
            "truncated": offset + len(entries) < len(names)}


def path_info(path: str) -> dict:
    """Inspect one filesystem path without following symlinks."""
    target = _path(path)
    info = target.lstat()
    if os.name == "nt":
        owner = None
        reparse = bool(info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)
        if not reparse:
            descriptor = win32security.GetNamedSecurityInfo(
                str(target), win32security.SE_FILE_OBJECT, win32security.OWNER_SECURITY_INFORMATION)
            owner = windows.sid_string(descriptor.GetSecurityDescriptorOwner())
        return {"path": str(target), "mode": None, "uid": None, "gid": None,
                "owner_sid": owner, "size": info.st_size, "mtime": info.st_mtime,
                "is_symlink": stat.S_ISLNK(info.st_mode), "is_reparse_point": reparse,
                "link_target": os.readlink(target) if stat.S_ISLNK(info.st_mode) else None}
    return {"path": str(target), "mode": oct(info.st_mode), "uid": info.st_uid,
            "gid": info.st_gid, "size": info.st_size, "mtime": info.st_mtime,
            "is_symlink": stat.S_ISLNK(info.st_mode),
            "link_target": os.readlink(target) if stat.S_ISLNK(info.st_mode) else None}
