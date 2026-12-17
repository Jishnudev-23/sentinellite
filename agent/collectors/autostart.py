"""Reads the places where Windows starts programs automatically.

Each function returns {location: value}, where value is what will run, or None if unknown.
An OSError means the source could not be read at all.
"""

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
_TASK_XML = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"
_INCLUDE_HIDDEN_TASKS = 1


def read_run_keys() -> Entries:
    """Run keys of the computer and of every user who is logged in and readable."""
    hives = [("HKLM", winreg.HKEY_LOCAL_MACHINE, "")]
    with winreg.OpenKey(winreg.HKEY_USERS, "") as users:
        for index in range(winreg.QueryInfoKey(users)[0]):
            sid = winreg.EnumKey(users, index)
            if not sid.endswith("_Classes"):
                hives.append((rf"HKU\{sid}", winreg.HKEY_USERS, sid + "\\"))

    entries: Entries = {}
    for label, hive, prefix in hives:
        for key_path in RUN_KEYS:
            try:
                with winreg.OpenKey(hive, prefix + key_path) as key:
                    for index in range(winreg.QueryInfoKey(key)[1]):
                        name, value, _ = winreg.EnumValue(key, index)
                        location = rf"{label}\{key_path}\{name or '(Default)'}"
                        entries[location] = None if value is None else str(value)
            except OSError:
                continue  # missing key, or another user's that we may not read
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
        "startup_folder": read_startup_folders,
        "scheduled_task": read_scheduled_tasks,
    }
