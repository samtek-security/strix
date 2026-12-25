import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


CONTAINERS = Path(__file__).resolve().parents[1] / "containers"
TEST = "<test><title>{0}</title><risk>{1}</risk><request><payload>{2}</payload></request></test>"


def _limit(directory):
    return subprocess.run(  # noqa: S603
        [sys.executable, "-I", str(CONTAINERS / "limit-sqlmap.py"), str(directory)],
        capture_output=True,
        text=True,
        check=False,
    )


def test_only_risk_one_tests_stay(tmp_path):
    rows = [
        ("and", 1, "AND 1=1 -- &lt;"),
        ("heavy", 2, "AND heavy"),
        ("or", 3, "OR 1=1"),
        ("union", 1, "x"),
    ]
    path = tmp_path / "boolean_blind.xml"
    path.write_text("<root>" + "".join(TEST.format(*row) for row in rows) + "</root>")

    done = _limit(tmp_path)

    assert done.returncode == 0, done.stderr
    assert "removed 2 tests" in done.stdout
    kept = ET.parse(path).getroot().findall("test")  # noqa: S314
    assert [test.findtext("title") for test in kept] == ["and", "union"]
    assert kept[0].findtext("request/payload") == "AND 1=1 -- <"


def test_the_build_fails_when_nothing_was_removed(tmp_path):
    assert _limit(tmp_path).returncode != 0
    (tmp_path / "a.xml").write_text("<root>" + TEST.format("and", 1, "AND 1=1") + "</root>")
    assert _limit(tmp_path).returncode != 0


def test_the_image_runs_it_on_the_installed_scanner():
    text = (CONTAINERS / "Dockerfile").read_text()
    assert "python3 -I /mnt/limit-sqlmap.py /usr/share/sqlmap/data/xml/payloads" in text
