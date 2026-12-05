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
        ("unrelated-success", 1),
        ("live-probe-error", 1),
        ("stopped-during-probe", 0),
        ("stopped-during-probe-missing-log", 1),
        ("stopped-during-probe-copy-error", 1),
        ("stopped-during-probe-late-marker", 1),
        ("zero-exit-during-probe", 1),
        ("marker-then-stopped", 1),
        ("partial-then-stopped", 1),
        ("token-then-stopped", 0),
        ("token-then-stopping", 0),
        ("token-then-stopping-slowly", 1),
        ("token-then-running", 1),
        ("partial-then-stopping", 1),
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
        running|live-probe-error) echo "running 0"; return ;;
        last-poll-exit) if [ "$ticks" -lt 60 ]; then echo "running 0"; return; fi ;;
        unknown-state) echo "dead 1"; return ;;
        inspect-error) touch "$work/exited"; echo "exited 1"; return 1 ;;
        zero-exit) echo "exited 0"; return ;;
        marker-then-stopped|partial-then-stopped|token-then-stopped)
          if [ -e "$work/exited" ]; then echo "exited 1"; return; fi ;;
        token-then-stopping*|partial-then-stopping|token-then-running)
          if [ -e "$work/exec-failed" ]; then
            n=$(($(cat "$work/lag" 2>/dev/null || echo 0) + 1)); echo "$n" >"$work/lag"
            case "$scenario" in
              token-then-running) echo "running 0"; return ;;
              token-then-stopping-slowly) if [ "$n" -le 6 ]; then echo "running 0"; return; fi ;;
              *) if [ "$n" -le 2 ]; then echo "running 0"; return; fi ;;
            esac
            echo "exited 1"; return
          fi ;;
        stopped-during-probe*) if [ -e "$work/exited" ]; then echo "exited 1"; return; fi ;;
        zero-exit-during-probe) if [ -e "$work/exited" ]; then echo "exited 0"; return; fi ;;
        invalid-exit) echo "exited unknown"; return ;;
      esac
      if [ "$ticks" = 0 ]; then
        echo "running 0"
      else
        if [ "$scenario" = late-marker ]; then touch "$work/late"; fi
        touch "$work/exited"
        echo "exited 1"
      fi ;;
    exec)
      [ "$2" = fixture ] && [ "$3" = sh ] && [ "$4" = -c ] || return 1
      [ "$7" = /tmp/recon-agent-ready ] || return 1
      case "$scenario" in
        unrelated-success) echo absent; return 0 ;;
        live-probe-error) echo "$8"; return 1 ;;
        stopped-during-probe-late-marker) touch "$work/exited" "$work/late"; return 1 ;;
        stopped-during-probe*|zero-exit-during-probe) touch "$work/exited"; return 1 ;;
        token-then-stopped) echo "$8"; touch "$work/exited"; return 1 ;;
        token-then-stopping*|token-then-running)
          echo "$8"; touch "$work/exec-failed" "$work/exited"; return 1 ;;
        partial-then-stopping) printf abs; touch "$work/exec-failed" "$work/exited"; return 1 ;;
        partial-then-stopped) printf pres; touch "$work/exited"; return 1 ;;
        marker-then-stopped) echo present; touch "$work/exited"; return 1 ;;
        transient-marker) touch "$work/recon-agent-ready" ;;
      esac
      sh -c "$5" "$6" "$work/recon-agent-ready" "$8" ;;
    cp)
      [ "$2" = "fixture:/tmp/." ] || return 1
      [ -e "$work/exited" ] || return 1
      echo cp >>"$work/reads"
      if [ "$scenario" = copy-error ] || [ "$scenario" = stopped-during-probe-copy-error ]; then
        echo "daemon unavailable" >&2; return 1
      fi
      if [ -e "$work/late" ]; then touch "$3/recon-agent-ready"; fi
      if [ "$scenario" = dangling-marker ]; then ln -s missing "$3/recon-agent-ready"; fi ;;
    logs)
      case "$scenario" in
        missing-log|stopped-during-probe-missing-log) echo "unrelated startup failure" ;;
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
        + '\n}\nstatus=0\nrefuse "fixture" none "$want" || status=1\nexit "$status"\n'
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
        assert "ready marker present" in result.stdout
    if scenario == "late-marker":
        assert (tmp_path / "exited").exists()
        assert "signalled ready" in result.stdout
