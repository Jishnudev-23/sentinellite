"""Tests for the registry readers. They use a made-up registry, not the real one."""

import sys
from contextlib import nullcontext

import pytest

from common.schema import new_event

if sys.platform != "win32":
    pytest.skip("needs the Windows registry module", allow_module_level=True)

from agent.collectors import autostart

NT = r"Software\Microsoft\Windows NT\CurrentVersion"
CURRENT = r"Software\Microsoft\Windows\CurrentVersion"
SID = "S-1-5-21-1"


class FakeRegistry:
    """Just enough of winreg: {(hive, key path): {value name: value}}."""

    HKEY_LOCAL_MACHINE = 1
    HKEY_USERS = 2

    def __init__(self, keys):
        self.keys = keys

    def OpenKey(self, hive, path):  # noqa: N802
        if path and (hive, path) not in self.keys:
            raise FileNotFoundError(path)
        return nullcontext((hive, path))

    def _below(self, key):
        hive, path = key
        start = path + "\\" if path else ""
        names = [p[len(start) :] for h, p in self.keys if h == hive and p.startswith(start)]
        return sorted({name.split("\\")[0] for name in names if name})

    def QueryInfoKey(self, key):  # noqa: N802
        return len(self._below(key)), len(self.keys.get(key, {})), 0

    def EnumKey(self, key, index):  # noqa: N802
        return self._below(key)[index]

    def EnumValue(self, key, index):  # noqa: N802
        name, value = list(self.keys[key].items())[index]
        return name, value, 1

    def QueryValueEx(self, key, name):  # noqa: N802
        if name not in self.keys[key]:
            raise FileNotFoundError(name)
        return self.keys[key][name], 1


@pytest.fixture
def registry(monkeypatch):
    """A registry as Windows sets it up."""
    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    startup = r"Microsoft\Windows\Start Menu\Programs\Startup"
    folders = rf"{CURRENT}\Explorer\User Shell Folders"
    keys = {
        (1, rf"{NT}\Winlogon"): {
            "Shell": "explorer.exe",
            "Userinit": r"C:\WINDOWS\system32\userinit.exe,",
        },
        (1, folders): {"Common Startup": rf"%ProgramData%\{startup}"},
        (1, r"System\CurrentControlSet\Control\Session Manager"): {
            "BootExecute": ["autocheck autochk *"]
        },
        (2, rf"{SID}\{folders}"): {"Startup": rf"%USERPROFILE%\AppData\Roaming\{startup}"},
    }
    monkeypatch.setattr(autostart, "winreg", FakeRegistry(keys))
    return keys


def test_usual_settings_are_not_listed(registry):
    assert autostart.read_logon_settings() == {}


@pytest.mark.parametrize(
    ("hive", "key", "name", "value", "label"),
    [
        (1, rf"{NT}\Winlogon", "Shell", "explorer.exe, a.exe", "HKLM"),
        (1, rf"{NT}\Winlogon", "Userinit", r"C:\Windows\system32\userinit.exe, a.exe", "HKLM"),
        (2, rf"{SID}\{NT}\Winlogon", "Shell", "a.exe", "HKU"),
        (2, rf"{SID}\{NT}\Windows", "Load", "a.exe", "HKU"),
    ],
)
def test_changed_setting_is_listed(registry, hive, key, name, value, label):
    registry.setdefault((hive, key), {})[name] = value
    [(location, found)] = autostart.read_logon_settings().items()
    assert location == rf"{label}\{key}\{name}"
    assert found == value
    data = {"mechanism": "logon_setting", "location": location, "value": found}
    new_event("persistence", "lab", "0.2.0", {**data, "process_name": None})


def test_several_boot_programs_become_one_text(registry):
    key = r"System\CurrentControlSet\Control\Session Manager"
    registry[(1, key)]["BootExecute"] = ["autocheck autochk *", "a.exe"]
    assert list(autostart.read_logon_settings().values()) == ["autocheck autochk *; a.exe"]


def test_run_keys_include_the_numbered_ones(registry):
    registry[(1, rf"{CURRENT}\Run")] = {"App": "app.exe"}
    registry[(1, rf"{CURRENT}\RunOnceEx")] = {}
    registry[(1, rf"{CURRENT}\RunOnceEx\0001")] = {"1": "b.exe"}
    registry[(1, rf"{CURRENT}\RunOnceEx\0001\Depend")] = {"1": "c.dll"}
    assert autostart.read_run_keys() == {
        rf"HKLM\{CURRENT}\Run\App": "app.exe",
        rf"HKLM\{CURRENT}\RunOnceEx\0001\1": "b.exe",
        rf"HKLM\{CURRENT}\RunOnceEx\0001\Depend\1": "c.dll",
    }
