"""Lists every running process quickly.

psutil can do this too, but on Windows without administrator rights it rescans the whole
system for each protected process. That made one check take about two seconds, during which
short-lived processes were missed. Here Windows returns the full table in one call.
"""

import ctypes
import sys
from ctypes import wintypes
from dataclasses import dataclass

import psutil


@dataclass(frozen=True)
class ProcessEntry:
    pid: int
    ppid: int
    name: str
    created: float  # only for comparing entries with each other, the unit differs by system


class _UnicodeString(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.USHORT),
        ("MaximumLength", wintypes.USHORT),
        ("Buffer", ctypes.c_void_p),
    ]


class _SystemProcessInformation(ctypes.Structure):
    # The start of SYSTEM_PROCESS_INFORMATION; later fields are not needed.
    _fields_ = [
        ("NextEntryOffset", wintypes.ULONG),
        ("NumberOfThreads", wintypes.ULONG),
        ("WorkingSetPrivateSize", ctypes.c_int64),
        ("HardFaultCount", wintypes.ULONG),
        ("NumberOfThreadsHighWatermark", wintypes.ULONG),
        ("CycleTime", ctypes.c_uint64),
        ("CreateTime", ctypes.c_int64),
        ("UserTime", ctypes.c_int64),
        ("KernelTime", ctypes.c_int64),
        ("ImageName", _UnicodeString),
        ("BasePriority", wintypes.LONG),
        ("UniqueProcessId", ctypes.c_void_p),
        ("InheritedFromUniqueProcessId", ctypes.c_void_p),
    ]


_SYSTEM_PROCESS_INFORMATION = 5
_STATUS_INFO_LENGTH_MISMATCH = 0xC0000004


def _windows_processes() -> list[ProcessEntry]:
    query = ctypes.windll.ntdll.NtQuerySystemInformation
    query.argtypes = [wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG, wintypes.PULONG]
    query.restype = wintypes.ULONG

    size = 1024 * 1024
    while True:
        buffer = ctypes.create_string_buffer(size)
        needed = wintypes.ULONG()
        status = query(_SYSTEM_PROCESS_INFORMATION, buffer, size, ctypes.byref(needed))
        if status != _STATUS_INFO_LENGTH_MISMATCH:
            break
        size = max(size * 2, needed.value + 64 * 1024)  # processes may start meanwhile
    if status != 0:
        raise OSError(f"cannot list processes, NTSTATUS 0x{status:08X}")

    entries = []
    offset = 0
    while True:
        info = _SystemProcessInformation.from_buffer(buffer, offset)
        image = info.ImageName
        name = ctypes.wstring_at(image.Buffer, image.Length // 2) if image.Buffer else ""
        entries.append(
            ProcessEntry(
                pid=info.UniqueProcessId or 0,
                ppid=info.InheritedFromUniqueProcessId or 0,
                name=name or "System Idle Process",
                created=info.CreateTime,
            )
        )
        if not info.NextEntryOffset:
            return entries
        offset += info.NextEntryOffset


def _psutil_processes() -> list[ProcessEntry]:
    entries = []
    for pid in psutil.pids():
        try:
            process = psutil.Process(pid)
            with process.oneshot():
                entry = ProcessEntry(pid, process.ppid(), process.name(), process.create_time())
        except (psutil.Error, OSError):
            continue  # it has already exited
        entries.append(entry)
    return entries


def list_processes() -> list[ProcessEntry]:
    """Return every process that is running now."""
    return _windows_processes() if sys.platform == "win32" else _psutil_processes()
