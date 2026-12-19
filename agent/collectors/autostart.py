"""Reads the places where Windows starts programs automatically.

Each function returns {location: value}, where value is what will run, or None if unknown.
An OSError means the source could not be read at all.
"""

import os
import sys
from collections.abc import Callable
from xml.etree import ElementTree

from agent.util import startup_folders

if sys.platform == "win32":
    import winreg

    import pythoncom
    import pywintypes
    import win32com.client

Entries = dict[str, str | None]

_CURRENT_VERSION = r"Microsoft\Windows\CurrentVersion"
RUN_KEYS = [
    rf"{software}\{_CURRENT_VERSION}\{key}"
    for software in (r"Software", r"Software\WOW6432Node")
    for key in ("Run", "RunOnce", r"Policies\Explorer\Run")
]
RUN_ONCE_EX = rf"Software\{_CURRENT_VERSION}\RunOnceEx"
_WINDOWS_NT = r"Software\Microsoft\Windows NT\CurrentVersion"
_CONTROL = r"System\CurrentControlSet\Control"
_SHELL_FOLDERS = rf"Software\{_CURRENT_VERSION}\Explorer\User Shell Folders"
_START_MENU = r"Microsoft\Windows\Start Menu\Programs\Startup"

# Single values that decide what starts at boot or logon: key, value name, and what Windows sets.
# The usual value is left out of the entries, so that a user logging in does not look like a change.
MACHINE_SETTINGS: list[tuple[str, str, list[str]]] = [
    (rf"{_WINDOWS_NT}\Winlogon", "Shell", ["explorer.exe"]),
    (
        rf"{_WINDOWS_NT}\Winlogon",
        "Userinit",
        [r"%SystemRoot%\system32\userinit.exe,", r"%SystemRoot%\system32\userinit.exe"],
    ),
    (_SHELL_FOLDERS, "Common Startup", [rf"%ProgramData%\{_START_MENU}"]),
    (rf"{_CONTROL}\Session Manager", "BootExecute", ["autocheck autochk *"]),
    (rf"{_CONTROL}\BootVerificationProgram", "ImagePath", []),
    (rf"{_CONTROL}\Terminal Server\Wds\rdpwd", "StartupPrograms", ["rdpclip"]),
]
USER_SETTINGS: list[tuple[str, str, list[str]]] = [
    (rf"{_WINDOWS_NT}\Winlogon", "Shell", ["explorer.exe"]),
    (rf"{_WINDOWS_NT}\Winlogon", "Userinit", []),
    (rf"{_WINDOWS_NT}\Windows", "Load", [""]),
    (rf"{_WINDOWS_NT}\Windows", "Run", [""]),
    (_SHELL_FOLDERS, "Startup", [rf"%USERPROFILE%\AppData\Roaming\{_START_MENU}"]),
]
_TASK_XML = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"
_INCLUDE_HIDDEN_TASKS = 1


def _hives() -> list[tuple[str, int, str]]:
    """The computer, then every user who is logged in: label, hive and start of the key path."""
    hives = [("HKLM", winreg.HKEY_LOCAL_MACHINE, "")]
    with winreg.OpenKey(winreg.HKEY_USERS, "") as users:
        for index in range(winreg.QueryInfoKey(users)[0]):
            sid = winreg.EnumKey(users, index)
            if not sid.endswith("_Classes"):
                hives.append((rf"HKU\{sid}", winreg.HKEY_USERS, sid + "\\"))
    return hives


def _read_values(hive: int, prefix: str, label: str, key_path: str, depth: int = 0) -> Entries:
    """All values of a key, and of the keys below it down to the given depth."""
    entries: Entries = {}
    try:
        with winreg.OpenKey(hive, prefix + key_path) as key:
            subkeys, values, _ = winreg.QueryInfoKey(key)
            for index in range(values):
                name, value, _ = winreg.EnumValue(key, index)
                location = rf"{label}\{key_path}\{name or '(Default)'}"
                entries[location] = None if value is None else str(value)
            below = [winreg.EnumKey(key, index) for index in range(subkeys)] if depth else []
    except OSError:
        return entries  # missing key, or another user's that we may not read
    for name in below:
        entries.update(_read_values(hive, prefix, label, rf"{key_path}\{name}", depth - 1))
    return entries


def read_run_keys() -> Entries:
    """Run keys of the computer and of every user who is logged in and readable."""
    entries: Entries = {}
    for label, hive, prefix in _hives():
        for key_path in RUN_KEYS:
            entries.update(_read_values(hive, prefix, label, key_path))
        # RunOnceEx keeps its commands in numbered keys, which can have a Depend key.
        entries.update(_read_values(hive, prefix, label, RUN_ONCE_EX, depth=2))
    return entries


def is_usual(value: str, usual: list[str]) -> bool:
    def plain(text: str) -> str:
        return os.path.expandvars(text).strip().lower()

    return plain(value) in [plain(text) for text in usual]


def read_logon_settings() -> Entries:
    """Values that replace or add to what Windows starts, if they are not the usual ones."""
    entries: Entries = {}
    for label, hive, prefix in _hives():
        settings = MACHINE_SETTINGS if label == "HKLM" else USER_SETTINGS
        for key_path, name, usual in settings:
            try:
                with winreg.OpenKey(hive, prefix + key_path) as key:
                    value, _ = winreg.QueryValueEx(key, name)
            except OSError:
                continue  # not set, or not readable
            text = "; ".join(value) if isinstance(value, list) else str(value)
            if not is_usual(text, usual):
                entries[rf"{label}\{key_path}\{name}"] = text
    return entries


def read_startup_folders() -> Entries:
    entries: Entries = {}
    for folder in startup_folders():
        try:
            files = list(folder.iterdir())
        except OSError:
            continue
        entries.update({str(f): str(f) for f in files if f.name.lower() != "desktop.ini"})
    return entries


def describe_task(xml: str) -> str | None:
    """Return what a scheduled task runs, from its XML definition."""
    try:
        # The text comes from the Task Scheduler, and expat limits entity expansion.
        task = ElementTree.fromstring(xml)  # noqa: S314
    except (ElementTree.ParseError, ValueError):
        return None
    actions = []
    for action in task.iterfind(f"{_TASK_XML}Actions/*"):
        if action.tag == f"{_TASK_XML}Exec":
            command = action.findtext(f"{_TASK_XML}Command") or ""
            arguments = action.findtext(f"{_TASK_XML}Arguments") or ""
            actions.append(f"{command} {arguments}".strip())
        elif action.tag == f"{_TASK_XML}ComHandler":
            actions.append("COM handler " + (action.findtext(f"{_TASK_XML}ClassId") or ""))
    return "; ".join(actions) or None


def read_scheduled_tasks() -> Entries:
    """Tasks visible to this user. Slow: about 0.7 seconds for 200 tasks."""
    entries: Entries = {}

    def visit(folder) -> None:
        for task in folder.GetTasks(_INCLUDE_HIDDEN_TASKS):
            try:
                entries[task.Path] = describe_task(task.Xml)
            except pywintypes.com_error:
                continue  # deleted while we were reading
        for child in folder.GetFolders(0):
            visit(child)

    pythoncom.CoInitialize()
    try:
        service = win32com.client.Dispatch("Schedule.Service")
        service.Connect()
        visit(service.GetFolder("\\"))
    except pywintypes.com_error as error:
        raise OSError(f"cannot read scheduled tasks: {error}") from error
    return entries


def autostart_sources() -> dict[str, Callable[[], Entries]]:
    """The readers for this system, by the mechanism name used in events."""
    if sys.platform != "win32":
        return {}  # cron and systemd come with Linux support
    return {
        "run_key": read_run_keys,
        "logon_setting": read_logon_settings,
        "startup_folder": read_startup_folders,
        "scheduled_task": read_scheduled_tasks,
    }
