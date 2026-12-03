import shutil
import subprocess
from pathlib import Path

import pytest


@pytest.mark.parametrize(
    ("scenario", "expected"),
    [
        ("refused", 0),
        ("running", 1),
        ("unknown-state", 1),
        ("inspect-error", 1),
        ("zero-exit", 1),
        ("invalid-exit", 1),
        ("missing-log", 1),
        ("partial-log", 1),
        ("log-error", 1),
        ("copy-error", 1),
        ("late-marker", 1),
        ("transient-marker", 1),
        ("last-poll-exit", 0),
        ("dangling-marker", 1),
    ],
)
def test_contained_refusal(tmp_path, scenario, expected):
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash is required for the smoke script fixture")
    script = (Path(__file__).resolve().parents[1] / "containers/tool-smoke.sh").read_text()
    refuse = script.split("\nrefuse() {\n", 1)[1].split("\n}\n", 1)[0]
    harness = (
        r"""
set -euo pipefail
work="$1"
scenario="$2"
want='ERROR: contained egress gateway CA is missing; refusing to start.'
contained=(-e RECON_EGRESS_UPSTREAM=http://gateway.invalid)
start() { id=fixture; }
ticks=0
sleep() { ticks=$((ticks + 1)); }
docker() {
  case "$1" in
    inspect)
      case "$scenario" in
        running) echo "running 0"; return ;;
        last-poll-exit) if [ "$ticks" -lt 60 ]; then echo "running 0"; return; fi ;;
        unknown-state) echo "dead 1"; return ;;
        inspect-error) echo "exited 1"; return 1 ;;
        zero-exit) echo "exited 0"; return ;;
        invalid-exit) echo "exited unknown"; return ;;
      esac
      if [ "$ticks" = 0 ]; then
        echo "running 0"
      else
        if [ "$scenario" = late-marker ]; then touch "$work/late"; fi
        touch "$work/exited"
        echo "exited 1"
      fi ;;
    cp)
      [ "$2" = "fixture:/tmp/." ] || return 1
      if [ ! -e "$work/exited" ]; then
        if [ "$scenario" = transient-marker ]; then touch "$3/recon-agent-ready"; fi
        return 0
      fi
      echo cp >>"$work/reads"
      if [ "$scenario" = copy-error ]; then echo "daemon unavailable" >&2; return 1; fi
      if [ -e "$work/late" ]; then touch "$3/recon-agent-ready"; fi
      if [ "$scenario" = dangling-marker ]; then ln -s missing "$3/recon-agent-ready"; fi ;;
    logs)
      case "$scenario" in
        missing-log) echo "unrelated startup failure" ;;
        partial-log) echo "unexpected: $want" ;;
        log-error) echo "$want"; return 1 ;;
        *) echo "$want" ;;
      esac ;;
    *) return 1 ;;
  esac
}
refuse() {
"""
        + refuse
        + '\n}\nrefuse "fixture" none "$want"\n'
    )
    result = subprocess.run(  # noqa: S603
        [bash, "-c", harness, "test", str(tmp_path), scenario],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == expected, result.stdout + result.stderr
    if scenario in {"running", "unknown-state", "inspect-error", "zero-exit", "invalid-exit"}:
        assert not (tmp_path / "reads").exists()
    if expected == 0:
        assert (tmp_path / "reads").exists()
    if scenario == "transient-marker":
        assert not (tmp_path / "exited").exists()
        assert "signalled ready" in result.stdout
    if scenario == "late-marker":
        assert (tmp_path / "exited").exists()
        assert "signalled ready" in result.stdout
