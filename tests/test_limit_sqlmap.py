import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest


SQLMAP = Path(__file__).resolve().parents[1] / "containers/sqlmap"
TEST = (
    "<test><title>{0}</title><risk>{1}</risk>"
    "<request><payload>{2}</payload><comment>{3}</comment></request></test>"
)
SAFE = TEST.format("and", 1, "AND 1=1 &lt;", "")
BOUNDARY = "<boundary><prefix>{0}</prefix><suffix>{1}</suffix></boundary>"


def _load(name):
    spec = importlib.util.spec_from_file_location(name, SQLMAP / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


limit = _load("limit")
options = _load("allowed_options")


@pytest.fixture
def sqlmap(tmp_path):
    (tmp_path / "lib/request").mkdir(parents=True)
    for name, patches in limit.PATCHES.items():
        (tmp_path / name).write_text("".join(before for before, _ in patches))
    folder = tmp_path / "data/xml/payloads"
    folder.mkdir(parents=True)
    unsafe = [
        TEST.format("heavy", 2, "AND heavy", ""),
        TEST.format("or", 3, "OR 1=1", ""),
        TEST.format("low risk or", 1, "OR 1=(SELECT SLEEP(5))", ""),
        TEST.format("comment", 1, "AND 1=1", "--"),
        TEST.format("rlike", 1, "RLIKE 0", ""),
    ]
    for name in (*limit.KEPT, *limit.EMPTIED):
        (folder / name).write_text(f"<root>{SAFE}{''.join(unsafe)}</root>")
    around = [
        ("'", " AND 'a'='a"),
        ("'", " OR 'a'='b"),
        ("", "[GENERIC_SQL_COMMENT]"),
        ("'||(", ")||'"),
        ("'+(", ")+'"),
    ]
    (tmp_path / "data/xml/boundaries.xml").write_text(
        f"<root>{''.join(BOUNDARY.format(*pair) for pair in around)}</root>"
    )
    return tmp_path


def _run(*arguments):
    return subprocess.run(  # noqa: S603
        [sys.executable, "-I", str(SQLMAP / "limit.py"), *map(str, arguments)],
        capture_output=True,
        text=True,
        check=False,
    )


def test_only_tests_that_narrow_the_rows_stay(sqlmap):
    assert _run("--check", sqlmap).returncode != 0

    done = _run(sqlmap)

    assert done.returncode == 0, done.stderr
    assert _run("--check", sqlmap).returncode == 0
    for name in limit.KEPT:
        assert (sqlmap / "data/xml/payloads" / name).read_text().count("<test>") == 1
    for name in limit.EMPTIED:
        assert "<test>" not in (sqlmap / "data/xml/payloads" / name).read_text()
    assert (sqlmap / "data/xml/boundaries.xml").read_text().count("<boundary>") == 1


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("lib/request/connect.py", "changed"),
        ("sqlmap.py", "changed"),
        ("data/xml/payloads/error_based.xml", "<root></root>"),
        (
            "data/xml/payloads/error_based.xml",
            f"<root><group>{SAFE}{TEST.format('or', 3, 'x', '')}</group></root>",
        ),
        ("data/xml/payloads/new.xml", f"<root>{SAFE}</root>"),
        ("data/xml/boundaries.xml", "<root></root>"),
    ],
)
def test_the_build_fails_when_sqlmap_has_changed(sqlmap, name, text):
    (sqlmap / name).write_text(text)
    assert _run(sqlmap).returncode != 0


@pytest.mark.parametrize(
    ("call", "why"),
    [
        ("URL, {}, (None, None), 'POST', None", "the method POST"),
        ("URL, {}, (None, None), 'GET', 'PUT'", "the method PUT"),
        ("URL, {}, (b'', None), 'GET', None", "a request with a body"),
        ("URL, {}, (None, 'a=1'), 'GET', None", "a request with a body"),
        (
            "URL, {b'X-HTTP-Method-Override': b'DELETE'}, (None, None), 'GET', None",
            "the header X-HTTP-Method-Override",
        ),
        ("URL, (), (), 'WebSocket'", "the method WebSocket"),
        ("URL + '&_method=DELETE', {}, (None, None), 'GET', None", "the parameter _method=DELETE"),
        ("URL + '&%5Fmethod[]=put', {}, (None, None), 'GET', None", "the parameter _method=put"),
    ],
)
def test_a_request_that_may_write_ends_the_scan(call, why):
    code = f"import read_only; URL = 'http://a.test/?id=1'; read_only.require_read({call})"
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code], capture_output=True, text=True, check=False, cwd=SQLMAP
    )
    assert done.returncode == 2
    assert f"Refused: {why}" in done.stderr


def test_a_reading_request_passes():
    read_only = _load("read_only")
    read_only.require_read(
        "http://a.test/?_method=get", {b"Cookie": b"a=1"}, (None, None), "GET", None
    )
    read_only.require_read("http://a.test/?method=DELETE", {}, (None, None), "HEAD", "HEAD")


def test_the_safe_values_are_always_set(monkeypatch):
    monkeypatch.setenv("SQLMAP_RISK", "3")
    given = options.checked(
        ["-u", "http://a.test/?id=1", "-p", "id", "--level", "5", "--batch", "--dump"]
    )
    assert given == [
        "--url=http://a.test/?id=1",
        "--level=5",
        "--threads=1",
        "--dump",
        "-p",
        "id",
        *options.FIXED,
    ]
    assert "SQLMAP_RISK" not in options.os.environ
    assert options.checked(["--version"]) == ["--version"]


@pytest.mark.parametrize(
    "extra",
    [
        "--data=a=1",
        "--dat=a=1",
        "--method=PUT",
        "--forms",
        "--risk=3",
        "--technique=U",
        "--technique=BEU",
        "--answers=extending=Y",
        "--multi-bit",
        "--graphql",
        "--hql",
        "--nosql",
        "--prefix=x",
        "--suffix=x",
        "--tamper=x",
        "--eval=x",
        "--preprocess=x",
        "--sql-query=x",
        "--os-shell",
        "--file-write=x",
        "-c=x",
        "-r=x",
        "-d=x",
        "--wizard",
        "--crawl=1",
        "--second-url=x",
        "--safe-post=x",
        "--csrf-url=x",
    ],
)
def test_any_other_option_stops_with_one_line(extra, capsys):
    with pytest.raises(SystemExit) as stopped:
        options.checked(["-u", "http://a.test/?id=1", extra])
    assert stopped.value.code == 2
    assert "sqlmap: error: " in capsys.readouterr().err


def test_a_second_answer_does_not_replace_the_fixed_one():
    given = options.checked(
        ["-u", "http://a.test/?id=1", "--answers=extending=N", "--answers=extending=N"]
    )
    assert [value for value in given if value.startswith("--answers")] == ["--answers=extending=N"]
    with pytest.raises(SystemExit):
        options.checked(
            ["-u", "http://a.test/?id=1", "--answers=extending=N", "--answers=extending=Y"]
        )


def test_the_image_limits_the_installed_scanner():
    text = (SQLMAP.parent / "Dockerfile").read_text()
    assert "python3 -I /usr/local/lib/recon/sqlmap/limit.py /usr/share/sqlmap\n" in text
