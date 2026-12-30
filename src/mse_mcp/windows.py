"""Windows identity, NTFS security and contained shell processes."""

import _winapi
import base64
import msvcrt
import os
import stat
import subprocess
import threading
from pathlib import Path
from contextlib import contextmanager

import ntsecuritycon
import pywintypes
import win32api
import win32con
import win32file
import win32job
import win32process
import win32security

ADMIN = "S-1-5-32-544"
SYSTEM = "S-1-5-18"
SECURITY_INFO = (win32security.OWNER_SECURITY_INFORMATION |
                 win32security.DACL_SECURITY_INFORMATION)
FULL_ACCESS = 0x1F01FF
# CreateFileW flags from the Windows SDK; pywin32 does not export all of them.
FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_SPAWN_LOCK = threading.Lock()


@contextmanager
def closing(handle):
    try:
        yield handle
    finally:
        handle.Close()


def sid_string(sid):
    return win32security.ConvertSidToStringSid(sid)


def token_identity(token):
    user = win32security.GetTokenInformation(token, win32security.TokenUser)
    groups = win32security.GetTokenInformation(token, win32security.TokenGroups)
    return sid_string(user[0]), {sid_string(sid) for sid, _ in groups}


def identity():
    with closing(win32security.OpenProcessToken(win32api.GetCurrentProcess(),
                                               win32con.TOKEN_QUERY)) as token:
        return token_identity(token)


def privileged():
    user, groups = identity()
    return user == SYSTEM or ADMIN in groups


def security_attributes(owner, aces, inherit=False):
    flags = "OICI" if inherit else ""
    sddl = "O:" + owner + "D:P" + "".join(
        "(A;" + flags + ";0x%08x;;;%s)" % (mask, sid)
        for sid, mask in sorted(aces.items()))
    attributes = pywintypes.SECURITY_ATTRIBUTES()
    attributes.SECURITY_DESCRIPTOR = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
        sddl, win32security.SDDL_REVISION_1)
    return attributes


def verify_security(descriptor, owner, allowed):
    if sid_string(descriptor.GetSecurityDescriptorOwner()) != owner:
        raise PermissionError("unexpected Windows object owner")
    acl = descriptor.GetSecurityDescriptorDacl()
    if acl is None:
        raise PermissionError("missing Windows DACL")
    actual = {}
    for index in range(acl.GetAceCount()):
        (kind, flags), mask, sid = acl.GetAce(index)
        name = sid_string(sid)
        if kind != 0 or name not in allowed or mask & ~allowed[name] or flags & 8:
            raise PermissionError("unexpected Windows access rule")
        actual[name] = actual.get(name, 0) | mask
    if actual != allowed:
        raise PermissionError("incomplete Windows access rules")


def private_aces(owner):
    return {sid: FULL_ACCESS for sid in (owner, ADMIN, SYSTEM)}


def state_directory():
    fallback = Path(os.environ["LOCALAPPDATA"]) if os.environ.get("LOCALAPPDATA") else Path.home() / "AppData/Local"
    state = Path(os.environ.get("XDG_STATE_HOME") or fallback)
    return state if state.is_absolute() else fallback


def private_directory(path, owner):
    aces = private_aces(owner)
    try:
        win32file.CreateDirectory(str(path), security_attributes(owner, aces, inherit=True))
    except pywintypes.error as exc:
        if exc.winerror != 183:
            raise OSError("cannot create private Windows directory") from exc
    with closing(win32file.CreateFile(
            str(path), win32con.READ_CONTROL | ntsecuritycon.FILE_READ_ATTRIBUTES,
            win32con.FILE_SHARE_READ | win32con.FILE_SHARE_WRITE,
            None, win32con.OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None)) as handle:
        attributes = win32file.GetFileInformationByHandle(handle)[0]
        if (not attributes & stat.FILE_ATTRIBUTE_DIRECTORY
                or attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            raise PermissionError("unsafe Windows directory")
        descriptor = win32security.GetSecurityInfo(
            handle, win32security.SE_FILE_OBJECT, SECURITY_INFO)
        verify_security(descriptor, owner, aces)
    return path


def private_append(directory, filename, data, owner):
    aces = private_aces(owner)
    path = directory / filename
    # Open only the object itself, never a reparse target; keep it non-shareable
    # for writes/deletion while verifying and flushing the record.
    with closing(win32file.CreateFile(
            str(path), win32con.GENERIC_WRITE | win32con.READ_CONTROL | ntsecuritycon.FILE_READ_ATTRIBUTES,
            win32con.FILE_SHARE_READ, security_attributes(owner, aces),
            win32con.OPEN_ALWAYS, FILE_FLAG_OPEN_REPARSE_POINT, None)) as handle:
        info = win32file.GetFileInformationByHandle(handle)
        if (info[0] & (stat.FILE_ATTRIBUTE_REPARSE_POINT | stat.FILE_ATTRIBUTE_DIRECTORY)
                or info[7] != 1):
            raise PermissionError("unsafe Windows audit file")
        descriptor = win32security.GetSecurityInfo(
            handle, win32security.SE_FILE_OBJECT, SECURITY_INFO)
        verify_security(descriptor, owner, aces)
        win32file.SetFilePointer(handle, 0, os.SEEK_END)
        _, count = win32file.WriteFile(handle, data)
        if count != len(data):
            raise OSError("short Windows audit write")
        win32file.FlushFileBuffers(handle)


def shell():
    return str(Path(win32api.GetSystemDirectory()) / "WindowsPowerShell/v1.0/powershell.exe")


def shell_arguments(command):
    script = ("[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); "
              "$OutputEncoding = [Console]::OutputEncoding; " + command)
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return [shell(), "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded]


class JobProcess:
    """Popen-like process handle, with the entire process tree in a Windows job."""

    def __init__(self, command, cwd, stdout, stderr, env):
        self._lock = threading.Lock()
        self._process = None
        self._job = win32job.CreateJobObject(None, "")
        self.returncode = None
        try:
            limits = win32job.QueryInformationJobObject(
                self._job, win32job.JobObjectExtendedLimitInformation)
            limits["BasicLimitInformation"]["LimitFlags"] |= win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            win32job.SetInformationJobObject(
                self._job, win32job.JobObjectExtendedLimitInformation, limits)
            self._launch(command, cwd, stdout, stderr, env)
        except BaseException:
            self._job.Close()
            self._job = None
            raise

    def _launch(self, command, cwd, stdout, stderr, env):
        args = shell_arguments(command)
        with _SPAWN_LOCK, open(os.devnull, "rb") as stdin:
            handles = []
            current = _winapi.GetCurrentProcess()
            def duplicate(stream):
                handle = _winapi.DuplicateHandle(
                    current, msvcrt.get_osfhandle(stream.fileno()), current,
                    0, True, _winapi.DUPLICATE_SAME_ACCESS)
                handles.append(handle)
                return handle
            try:
                startup = subprocess.STARTUPINFO()
                startup.dwFlags = subprocess.STARTF_USESTDHANDLES
                startup.hStdInput = duplicate(stdin)
                startup.hStdOutput = duplicate(stdout)
                startup.hStdError = (startup.hStdOutput if stderr == subprocess.STDOUT
                                     else duplicate(stderr))
                startup.lpAttributeList = {"handle_list": handles}
                # Attach before the first instruction executes; children cannot
                # escape during the creation/assignment interval.
                process, thread, pid, _ = _winapi.CreateProcess(
                    args[0], subprocess.list2cmdline(args), None, None, True,
                    0x00000004 | subprocess.CREATE_NO_WINDOW | 0x00000400,
                    env, cwd, startup)
                try:
                    win32job.AssignProcessToJobObject(self._job, process)
                    win32process.ResumeThread(thread)
                except BaseException:
                    _winapi.TerminateProcess(process, 1)
                    _winapi.WaitForSingleObject(process, _winapi.INFINITE)
                    _winapi.CloseHandle(process)
                    raise
                finally:
                    _winapi.CloseHandle(thread)
                self._process, self.pid = process, pid
            finally:
                for handle in handles:
                    _winapi.CloseHandle(handle)

    def poll(self):
        with self._lock:
            if self.returncode is None and _winapi.WaitForSingleObject(self._process, 0) == 0:
                self.returncode = _winapi.GetExitCodeProcess(self._process)
                # Reap descendants even if the shell exited before them.
                self._job.Close()
                self._job = None
            return self.returncode

    def wait(self, timeout=None):
        millis = _winapi.INFINITE if timeout is None else min(0xFFFFFFFE, max(0, int(timeout * 1000 + 0.999)))
        if _winapi.WaitForSingleObject(self._process, millis) == 258:
            raise subprocess.TimeoutExpired(shell(), timeout)
        return self.poll()

    def terminate_tree(self, force=False):
        with self._lock:
            if self._job is not None:
                win32job.TerminateJobObject(self._job, 1)

    def __del__(self):
        if getattr(self, "_job", None) is not None:
            self._job.Close()
        if getattr(self, "_process", None) is not None:
            _winapi.CloseHandle(self._process)

