"""The validation script must get past a test that hangs. Nothing here runs an attack: a small fake
module stands in for Atomic Red Team."""

import subprocess
import sys
import time
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parent.parent / "validation" / "Invoke-Validation.ps1"

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="needs Windows PowerShell")

# Test 1 works, test 2 fails, and test 3 never ends and leaves a child process running.
FAKE_MODULE = """
function Invoke-AtomicTest($AtomicTechnique, $TestNumbers, $PathToAtomicsFolder, $TimeoutSeconds,
                           [switch] $Cleanup) {
    "$AtomicTechnique $TestNumbers $TimeoutSeconds $Cleanup" |
        Out-File "$PathToAtomicsFolder\\ran.txt"
    if ($TestNumbers -eq 2) { throw 'broken' }
    if ($TestNumbers -eq 3) {
        $child = Start-Process ping.exe '-t 127.0.0.1' -WindowStyle Hidden -PassThru
        $child.Id | Out-File "$PathToAtomicsFolder\\child.txt"
        while ($true) { Start-Sleep 1 }
    }
}
"""

# Loads only the function, not the rest of the script.
CALLER = """
$tree = [Management.Automation.Language.Parser]::ParseFile('{script}', [ref] $null, [ref] $null)
$function = $tree.Find({{ $args[0].Name -eq 'Invoke-AtomicStep' }}, $true)
. ([scriptblock]::Create($function.Extent.Text))
$ErrorActionPreference = 'Stop'
$common = @{{ AtomicTechnique = 'T0000'; TestNumbers = {number}; PathToAtomicsFolder = '{folder}' }}
$note = Invoke-AtomicStep '{module}' $common {limit} '{options}'
"NOTE[$note]"
if (Test-Path '{folder}\\child.txt') {{
    $id = [int] (Get-Content '{folder}\\child.txt')
    "CHILD[$([bool] (Get-Process -Id $id -ErrorAction SilentlyContinue))]"
}}
"""


def run_step(tmp_path: Path, number: int, limit: int, options: str) -> str:
    folder = tmp_path / "with space"
    folder.mkdir()
    module = folder / "Fake.psm1"
    module.write_text(FAKE_MODULE, "utf-8")
    caller = tmp_path / "caller.ps1"
    caller.write_text(
        CALLER.format(
            script=SCRIPT, number=number, folder=folder, module=module, limit=limit, options=options
        ),
        "utf-8",
    )
    command = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(caller)]
    result = subprocess.run(command, capture_output=True, text=True, timeout=120)  # noqa: S603
    assert result.returncode == 0, result.stderr
    assert (folder / "ran.txt").exists(), result.stdout
    return result.stdout + (folder / "ran.txt").read_text("utf-16")


def test_step_passes_the_options_on(tmp_path: Path) -> None:
    output = run_step(tmp_path, 1, 60, "-TimeoutSeconds 7")
    assert "NOTE[]" in output
    assert "T0000 1 7 False" in output


def test_cleanup_failure_is_noted(tmp_path: Path) -> None:
    output = run_step(tmp_path, 2, 60, "-Cleanup")
    assert "NOTE[Error:" in output
    assert "True" in output


def test_hanging_step_is_stopped_with_its_children(tmp_path: Path) -> None:
    started = time.monotonic()
    output = run_step(tmp_path, 3, 15, "-TimeoutSeconds 5")
    assert "NOTE[Stopped after 15 seconds]" in output
    assert "CHILD[False]" in output
    assert time.monotonic() - started < 60
