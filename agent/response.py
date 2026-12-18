"""Response actions on the monitored computer: end a process, quarantine or restore a file,
and isolate the host from the network.

In dry_run mode, the default, every check runs and the result says what would have been
done, but nothing is changed. Actions run only with response_mode = "enabled" in the config.

Commands come from the server, which a mistake or an attacker could make wrong, so each
action checks its target here, on the computer itself, before touching it.
"""

import hashlib
import ipaddress
import json
import logging
import os
import shutil
import socket
import stat
import subprocess  # noqa: S404 - runs netsh and icacls with fixed arguments, never a shell
import sys
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import psutil

from common.integrity import FOLDERS, ROOT

log = logging.getLogger(__name__)

# Ending these would crash or lock the computer. Names are compared in lower case.
PROTECTED_PROCESSES = frozenset(
    "system registry smss.exe csrss.exe wininit.exe winlogon.exe services.exe lsass.exe "
    "lsaiso.exe svchost.exe dwm.exe fontdrvhost.exe explorer.exe memcompression "
    "msmpeng.exe nissrv.exe securityhealthservice.exe init systemd sshd".split()
)
# Processes are seen within a second of starting. One that started much later than the
# alert's event is another program that was given the same process id.
PID_REUSE_SECONDS = 10
RULE_NAME = "SentinelLite isolation"
# DHCP stays allowed, or the host would lose its address while isolated.
UDP_PORTS_TO_BLOCK = "1-66,69-65535"
MAX_REMEMBERED = 1000

Runner = Callable[..., subprocess.CompletedProcess]


class Refused(Exception):
    """The action is unsafe or impossible. The message says why."""


def system_folders() -> list[Path]:
    """Folders whose files must never be moved: losing one could break the computer."""
    if sys.platform == "win32":
        names = ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432")
        folders = [Path(os.environ[name]) for name in names if os.environ.get(name)]
        data = os.environ.get("ProgramData")
        return folders + ([Path(data) / "Microsoft"] if data else [])
    return [Path(p) for p in ("/bin", "/boot", "/etc", "/lib", "/lib64", "/sbin", "/usr")]


def _inside(path: Path, folder: Path) -> bool:
    path_text = os.path.normcase(os.path.abspath(path))
    folder_text = os.path.normcase(os.path.abspath(folder))
    try:
        return os.path.commonpath([path_text, folder_text]) == folder_text
    except ValueError:  # different drives
        return False


def _sha256(path: Path) -> str:
    with open(path, "rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def block_ranges(allowed: Iterable[str]) -> list[str]:
    """Every address except loopback and the allowed ones, as ranges for the firewall."""
    keep: dict[int, list[tuple[int, int]]] = {4: [], 6: []}
    for network in ["127.0.0.0/8", "::1/128", *allowed]:
        net = ipaddress.ip_network(network, strict=False)
        keep[net.version].append((int(net[0]), int(net[-1])))
    ranges = []
    for version, top, kind in (
        (4, 2**32 - 1, ipaddress.IPv4Address),
        (6, 2**128 - 1, ipaddress.IPv6Address),
    ):
        start = 0
        for first, last in sorted(keep[version]):
            if first > start:
                ranges.append(f"{kind(start)}-{kind(first - 1)}")
            start = max(start, last + 1)
        if start <= top:
            ranges.append(f"{kind(start)}-{kind(top)}")
    return ranges


def _shown(steps: list[list[str]]) -> str:
    """Commands as they could be typed, for dry-run results."""
    return " ; ".join(subprocess.list2cmdline(step) for step in steps)


class Responder:
    def __init__(
        self,
        mode: str,
        quarantine_dir: Path,
        state_dir: Path,
        server_url: str | None,
        protected: Iterable[Path] = (),
        run: Runner = subprocess.run,
        platform: str = sys.platform,
    ) -> None:
        if mode not in ("dry_run", "enabled"):
            raise ValueError(f"unknown response mode {mode!r}")
        self.mode = mode
        self._quarantine = quarantine_dir.resolve()
        self._state = state_dir.resolve()
        self._server_url = server_url
        self._run = run
        self._platform = platform
        # The agent's code, the Python that runs it, and its own files.
        code = [ROOT / folder for folder in FOLDERS] + [Path(sys.prefix), Path(sys.base_prefix)]
        own = [*code, self._quarantine, self._state, *protected]
        self._protected = [Path(p).resolve() for p in own] + system_folders()
        self._done_file = self._state / "handled-commands.json"
        self._isolation_file = self._state / "isolation.json"
        self._firewall_backup = self._state / "firewall-before.wfw"
        self._done = self._load_done()
        self._actions: dict[str, Callable[[int, dict[str, Any]], tuple[str, str, dict]]] = {
            "kill_process": self._kill,
            "quarantine_file": self._quarantine_file,
            "restore_file": self._restore_file,
            "isolate_host": self._isolate,
            "release_host": self._release,
        }

    @property
    def enabled(self) -> bool:
        return self.mode == "enabled"

    def status(self) -> dict[str, Any]:
        return {"response_mode": self.mode, "isolated": self._isolation_file.exists()}

    def handle(self, command: dict[str, Any]) -> dict[str, Any] | None:
        """Carry out one command. Returns the result to report, or None if it is malformed."""
        command_id = command.get("id")
        action = command.get("action")
        arguments = command.get("arguments")
        if not isinstance(command_id, int) or not isinstance(arguments, dict):
            log.warning("ignored a malformed command")
            return None
        extra: dict[str, Any] = {}
        if command_id in self._done:
            status, detail = "refused", "This command was already handled."
        elif action not in self._actions:
            status, detail = "refused", f"Unknown action {action!r}."
        else:
            try:
                status, detail, extra = self._actions[action](command_id, arguments)
            except Refused as error:
                status, detail = "refused", str(error)
            except (KeyError, TypeError, ValueError) as error:
                status, detail = "refused", f"The command is incomplete: {error!r}."
            except (OSError, psutil.Error, subprocess.SubprocessError) as error:
                status, detail = "failed", f"{type(error).__name__}: {error}"
            self._remember(command_id)
        log.warning("response action %s %s: %s", action, status, detail)
        return {"id": command_id, "status": status, "detail": detail[:2000], **extra}

    def _outcome(self, would: str, act: Callable[[], tuple[str, dict]]) -> tuple[str, str, dict]:
        """Do it, or in dry_run only say what would be done."""
        if not self.enabled:
            return "dry_run", f"Dry run: would {would}", {}
        detail, extra = act()
        return "done", detail, extra

    # Processes

    def _kill(self, _: int, arguments: dict[str, Any]) -> tuple[str, str, dict]:
        pid, name = arguments["pid"], str(arguments["name"])
        if not isinstance(pid, int) or pid <= 4:
            raise Refused(f"Process ID {pid} belongs to the system.")
        own = psutil.Process()
        if pid == own.pid or pid in {parent.pid for parent in own.parents()}:
            raise Refused("That is the agent itself, or the program that started it.")
        try:
            process = psutil.Process(pid)
            actual = process.name()
            started = process.create_time()
        except psutil.NoSuchProcess as error:
            raise Refused(f"Process {pid} ({name}) has already exited.") from error
        if actual.casefold() != name.casefold():
            raise Refused(f"Process ID {pid} now belongs to {actual}, not {name}.")
        seen_at = datetime.fromisoformat(arguments["seen_at"]).timestamp()
        if started > seen_at + PID_REUSE_SECONDS:
            raise Refused(f"{actual} with ID {pid} started after the alert: it is another process.")
        if actual.casefold() in PROTECTED_PROCESSES:
            raise Refused(f"{actual} is needed by the system.")

        def act() -> tuple[str, dict]:
            process.kill()
            process.wait(5)
            return f"Ended {actual} (process ID {pid}).", {}

        return self._outcome(f"end {actual} (process ID {pid}).", act)

    # Files

    def _check_file(self, path: Path) -> None:
        if not path.is_absolute():
            raise Refused("The path is not absolute.")
        try:
            info = os.lstat(path)
        except FileNotFoundError as error:
            raise Refused(f"{path} no longer exists.") from error
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise Refused(f"{path} is not a regular file.")
        for folder in self._protected:
            if _inside(path, folder):
                raise Refused(f"{path} is in {folder}, which is protected.")

    def _quarantine_file(self, command_id: int, arguments: dict[str, Any]) -> tuple[str, str, dict]:
        path = Path(arguments["path"])
        self._check_file(path)
        digest = _sha256(path)
        expected = arguments.get("sha256")
        if expected and digest != expected:
            raise Refused("The file changed since the alert, so it is not the one flagged.")
        size = path.stat().st_size

        def act() -> tuple[str, dict]:
            self._prepare_quarantine()
            stored = self._quarantine / f"{command_id}.bin"
            # The new name has no program extension, so it cannot be started by a double click.
            shutil.move(path, stored)
            record = {
                "path": str(path),
                "sha256": digest,
                "size": size,
                "quarantined_at": datetime.now(UTC).isoformat(),
                "command_id": command_id,
            }
            (self._quarantine / f"{command_id}.json").write_text(json.dumps(record), "utf-8")
            self._lock_down(stored)
            extra = {"sha256": digest, "size": size, "stored_as": stored.name}
            return f"Moved {path} to the quarantine folder as {stored.name}.", extra

        return self._outcome(f"move {path} to the quarantine folder.", act)

    def _restore_file(self, _: int, arguments: dict[str, Any]) -> tuple[str, str, dict]:
        item = int(arguments["item"])
        stored = self._quarantine / f"{item}.bin"
        record_path = self._quarantine / f"{item}.json"
        try:
            record = json.loads(record_path.read_text("utf-8"))
        except FileNotFoundError as error:
            raise Refused(f"Quarantine item {item} does not exist, or was restored.") from error
        original = Path(record["path"])
        if original.exists():
            raise Refused(f"Something else is at {original} now.")
        if not original.parent.is_dir():
            raise Refused(f"The folder {original.parent} no longer exists.")
        if _sha256(stored) != record["sha256"]:
            raise Refused("The quarantined file was changed. It is left where it is.")

        def act() -> tuple[str, dict]:
            shutil.move(stored, original)
            record_path.unlink()
            extra = {"sha256": record["sha256"], "size": record["size"]}
            return f"Restored {original}.", extra

        return self._outcome(f"restore {original}.", act)

    def _prepare_quarantine(self) -> None:
        self._quarantine.mkdir(parents=True, exist_ok=True)
        self._lock_down(self._quarantine)

    def _lock_down(self, path: Path) -> None:
        """Leave access only to administrators, the system and the agent's own account."""
        if self._platform != "win32":
            os.chmod(path, 0o700 if path.is_dir() else 0o600)
            return
        if path.is_file():
            # A moved file keeps the permissions it had where it was. Dropping them leaves
            # only those it inherits from the locked folder.
            command = ["icacls", str(path), "/reset"]
        else:
            user = os.environ.get("USERNAME", "")
            grants = ["*S-1-5-32-544:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F"]  # Administrators, SYSTEM
            if user:
                grants.append(f"{user}:(OI)(CI)F")
            command = ["icacls", str(path), "/inheritance:r", "/grant:r", *grants]
        result = self._run(command, capture_output=True, text=True, check=False)  # noqa: S603
        if result.returncode:
            log.warning("could not restrict access to %s: %s", path, result.stdout.strip())

    # Network

    def _server_addresses(self) -> list[str]:
        url = urlsplit(self._server_url or "")
        if not url.hostname:
            raise Refused("No server is configured, so isolation would cut the agent off.")
        try:
            found = socket.getaddrinfo(url.hostname, url.port or 80, proto=socket.IPPROTO_TCP)
        except OSError as error:
            raise Refused(f"Cannot look up the server's address: {error}") from error
        return sorted({info[4][0] for info in found})

    def _netsh_rules(self, addresses: list[str]) -> list[list[str]]:
        remote = "remoteip=" + ",".join(block_ranges(addresses))
        rules = []
        for direction in ("out", "in"):
            for protocol, ports in (("tcp", None), ("udp", UDP_PORTS_TO_BLOCK)):
                rule = ["netsh", "advfirewall", "firewall", "add", "rule", f"name={RULE_NAME}"]
                rule += [f"dir={direction}", "action=block", f"protocol={protocol}", remote]
                rule += [f"remoteport={ports}"] if ports else []
                rules.append([*rule, "profile=any", "enable=yes"])
        return rules

    def _isolate(self, _: int, arguments: dict[str, Any]) -> tuple[str, str, dict]:
        if self._platform != "win32":
            raise Refused("Isolation is only built for Windows.")
        addresses = self._server_addresses()
        delete = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={RULE_NAME}"]
        steps = []
        first = not self._isolation_file.exists()
        if first:  # keep the backup from before the first isolation
            steps.append(["netsh", "advfirewall", "export", str(self._firewall_backup)])
        steps += [["netsh", "advfirewall", "set", "allprofiles", "state", "on"], delete]
        steps += self._netsh_rules(addresses)
        allowed = ", ".join(addresses)

        def act() -> tuple[str, dict]:
            self._state.mkdir(parents=True, exist_ok=True)
            if first:
                self._firewall_backup.unlink(missing_ok=True)  # netsh will not overwrite it
            for step in steps:
                self._run(step, capture_output=True, text=True, check=step is not delete)  # noqa: S603
            state = {"since": datetime.now(UTC).isoformat(), "allowed": addresses}
            self._isolation_file.write_text(json.dumps(state), "utf-8")
            return f"Isolated: only {allowed}, loopback and DHCP are reachable.", {}

        would = f"block all network traffic except to {allowed}, loopback and DHCP"
        return self._outcome(f"{would}, by running: " + _shown(steps), act)

    def _release(self, _: int, arguments: dict[str, Any]) -> tuple[str, str, dict]:
        if self._platform != "win32":
            raise Refused("Isolation is only built for Windows.")
        if not self._isolation_file.exists():
            raise Refused("The host is not isolated.")
        delete = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={RULE_NAME}"]
        steps = [delete]
        if self._firewall_backup.exists():  # also puts back whether the firewall was on
            steps.insert(0, ["netsh", "advfirewall", "import", str(self._firewall_backup)])

        def act() -> tuple[str, dict]:
            for step in steps:
                self._run(step, capture_output=True, text=True, check=step is not delete)  # noqa: S603
            self._isolation_file.unlink()
            self._firewall_backup.unlink(missing_ok=True)
            return "Released: the firewall is back as it was before isolation.", {}

        return self._outcome("undo the isolation by running: " + _shown(steps), act)

    # Commands already handled, so that none is ever carried out twice

    def _load_done(self) -> list[int]:
        try:
            done = json.loads(self._done_file.read_text("utf-8"))
        except (OSError, ValueError):
            return []
        return [n for n in done if isinstance(n, int)] if isinstance(done, list) else []

    def _remember(self, command_id: int) -> None:
        self._done = [*self._done, command_id][-MAX_REMEMBERED:]
        try:
            self._state.mkdir(parents=True, exist_ok=True)
            temporary = self._done_file.with_suffix(".tmp")
            temporary.write_text(json.dumps(self._done), "utf-8")
            os.replace(temporary, self._done_file)
        except OSError as error:
            log.warning("cannot save the handled commands: %s", error)
