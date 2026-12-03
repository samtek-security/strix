import shutil
import subprocess
from pathlib import Path

import pytest


@pytest.mark.parametrize(
    ("copy_result", "marker", "expected"),
    [(0, False, 0), (0, True, 1), (1, False, 1)],
)
def test_refusal_requires_a_successful_post_exit_marker_check(
    tmp_path, copy_result, marker, expected
):
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash is required for the smoke script fixture")
    script = (Path(__file__).resolve().parents[1] / "containers/tool-smoke.sh").read_text()
    refuse = script.split("\nrefuse() {\n", 1)[1].split("\n}\n", 1)[0]
    harness = (
        r"""
set -eu
work="$1"
copy_result="$2"
marker="$3"
contained=(-e RECON_EGRESS_UPSTREAM=http://gateway:8888)
start() { id=fixture; }
ready() { return 1; }
docker() {
  case "$1" in
    inspect) echo "exited 1"; touch "$work/exited" ;;
    cp)
      test -f "$work/exited" || return 1
      if [ "$copy_result" -ne 0 ]; then return "$copy_result"; fi
      if [ "$marker" = 1 ]; then touch "$3/recon-agent-ready"; fi ;;
    logs) echo "gateway CA is missing" ;;
  esac
}
refuse() {
"""
        + refuse
        + r"""
}
refuse "fixture" none "gateway CA is missing"
"""
    )
    result = subprocess.run(  # noqa: S603
        [bash, "-c", harness, "test", str(tmp_path), str(copy_result), str(int(marker))],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == expected, result.stdout + result.stderr
