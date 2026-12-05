"""A zero exit status from Ghidra alone is not image acceptance."""
import os
from pathlib import Path
import shutil
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.skipif(os.name == "nt" or shutil.which("sh") is None, reason="POSIX image build")
@pytest.mark.parametrize("scenario,expected", [
    ("pass", True),
    ("decode_missing_marker", False),
    ("decode_script_error", False),
    ("srvdsp_missing_marker", False),
    ("srvdsp_script_error", False),
    ("nonzero", False),
])
def test_sunplus_smoke_requires_both_success_markers(tmp_path, scenario, expected):
    ghidra = tmp_path / "ghidra"
    sla = ghidra / "Ghidra/Processors/SunplusSPHEAudioDSP/data/languages/sunplus_sphe_audio_dsp.sla"
    sla.parent.mkdir(parents=True)
    sla.write_bytes(b"fixture")
    headless = ghidra / "support/analyzeHeadless"
    headless.parent.mkdir()
    headless.write_text("""#!/bin/sh
set -eu
case "$2" in
    sunplus-smoke)
        marker='SunplusDSPDecodeSmoke.java> SUNPLUS_DSP_DECODE_SMOKE=PASS'
        test "$(wc -c < "$4")" -eq 108
        phase=decode
        ;;
    sunplus-srvdsp)
        marker='SunplusSrvdspAcceptance.java> SUNPLUS_SRVDSP_ACCEPTANCE=PASS'
        phase=srvdsp
        ;;
    *) exit 99 ;;
esac
while test "$#" -gt 0; do
    if test "$1" = -scriptPath; then
        shift
        test "$(find "$1" -name '*.java' | wc -l)" -eq 3
        test ! -e "$1/unrelated.java"
    fi
    shift
done
case "$SCENARIO" in
    nonzero) exit 2 ;;
    "${phase}_missing_marker") exit 0 ;;
    "${phase}_script_error") echo 'ERROR REPORT SCRIPT ERROR: fixture' ;;
esac
echo "$marker"
""", encoding="utf-8")
    headless.chmod(0o755)
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    for name in ("SunplusDSPDecodeSmoke.java", "SunplusSrvdspAnalyze.java",
                 "SunplusSrvdspAcceptance.java", "unrelated.java"):
        (scripts / name).write_text("// fixture\n", encoding="utf-8")
    fixtures = tmp_path / "fixtures"
    fixtures.mkdir()
    (fixtures / "srvdsp.bin").write_bytes(b"fixture")
    result = subprocess.run(
        ["sh", str(ROOT / "docker/sunplus-smoke.sh"), str(scripts), str(fixtures)],
        env={**os.environ, "GHIDRA_HOME": str(ghidra), "SCENARIO": scenario},
        capture_output=True, text=True, timeout=15, check=False,
    )
    assert (result.returncode == 0) is expected, result.stdout + result.stderr
    assert ("SUNPLUS_IMAGE_ACCEPTANCE_PASS" in result.stdout) is expected
