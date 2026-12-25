import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest


SQLMAP = Path(__file__).resolve().parents[1] / "containers/sqlmap"
TEST = (
    "<test><title>{0}</title><risk>{1}</risk><where>1</where>"
    "<request><payload>{2}</payload><comment>{3}</comment></request></test>"
)
SAFE = TEST.format("and", 1, "AND 1=1 &lt;", "")
TARGET = ["-u", "http://a.test/?id=1"]
BOUNDARY = "<boundary><prefix>{0}</prefix><suffix>{1}</suffix></boundary>"


sys.path.insert(0, str(SQLMAP))  # read_only imports allowed_options, as it does inside sqlmap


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
    for folder in ("lib/controller", "lib/core", "thirdparty/identywaf", *limit.REMOVED):
        (tmp_path / folder).mkdir(parents=True)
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
        TEST.format("another value", 1, "(SELECT 1234)", "").replace(">1</where", ">3</where"),
    ]
    for name in (*limit.KEPT, *limit.EMPTIED):
        (folder / name).write_text(f"<root>{SAFE * 30}{''.join(unsafe)}</root>")
    around = [
        ("'", " AND 'a'='a"),
        ("'", " OR 'a'='b"),
        ("", "[GENERIC_SQL_COMMENT]"),
        ("'||(", ")||'"),
        ("'+(", ")+'"),
    ]
    (tmp_path / "data/xml/boundaries.xml").write_text(
        f"<root>{''.join(BOUNDARY.format(*pair) for pair in around) * 15}</root>"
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
        assert (sqlmap / "data/xml/payloads" / name).read_text().count("<test>") == 30
    for name in limit.EMPTIED:
        assert "<test>" not in (sqlmap / "data/xml/payloads" / name).read_text()
    assert (sqlmap / "data/xml/boundaries.xml").read_text().count("<boundary>") == 15


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("lib/request/connect.py", "changed"),
        ("sqlmap.py", "changed"),
        ("lib/request/redirecthandler.py", "changed"),
        ("lib/controller/checks.py", "changed"),
        ("data/xml/payloads/error_based.xml", "<root></root>"),
        ("data/xml/payloads/error_based.xml", f"<root>{SAFE * 5}</root>"),
        (
            "data/xml/payloads/error_based.xml",
            f"<root><group>{SAFE * 30}{TEST.format('or', 3, 'x', '')}</group></root>",
        ),
        ("data/xml/payloads/new.xml", f"<root>{SAFE * 30}</root>"),
        ("data/xml/boundaries.xml", "<root></root>"),
        ("data/xml/boundaries.xml", f"<root>{BOUNDARY.format('', '')}</root>"),
    ],
)
def test_the_build_fails_when_sqlmap_has_changed(sqlmap, name, text):
    (sqlmap / name).write_text(text)
    assert _run(sqlmap).returncode != 0


@pytest.mark.parametrize("name", limit.REMOVED)
def test_the_other_programs_in_the_package_are_removed(sqlmap, name):
    assert _run(sqlmap).returncode == 0
    assert not (sqlmap / name).exists()
    (sqlmap / name).mkdir()
    check = _run("--check", sqlmap)
    assert check.returncode != 0 and f"{name} is still there" in check.stderr


def test_the_build_fails_when_the_second_scanner_has_moved(sqlmap):
    (sqlmap / "extra/esperanto").rename(sqlmap / "extra/other")
    assert _run(sqlmap).returncode != 0


def test_the_limits_go_in_once(sqlmap):
    assert _run(sqlmap).returncode == 0
    again = _run(sqlmap)
    assert again.returncode != 0 and "limited already" in again.stderr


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
        *(
            (
                f"'http://a.test{address}', {{}}, (None, None), 'GET', None",
                f"names an action, {why}",
            )
            for address, why in (
                ("/items/delete?id=5", "delete"),
                ("/deleteItem.php?id=5", "delete"),
                ("/items/%64elete/5?id=5", "delete"),
                ("/index.php?action=remove&id=5", "remove"),
                ("/index.php?id=5&do=Update", "update"),
                ("/index.php?logout=1&id=5", "logout"),
                ("/LogOut?id=5", "logout"),
                ("/api/HTTPDelete?id=5", "delete"),
                ("/comment?id=5", "comment"),
                ("/items/5/archive", "archive"),
                ("/items/list/deleteAll", "delete"),
                ("/upload/image?id=5", "upload"),
                ("/index.php?report=5", "report"),
                ("/index.php?action=post", "post"),
            )
        ),
    ],
)
def test_a_request_that_may_write_ends_the_scan(call, why):
    code = f"import read_only; URL = 'http://a.test/?id=1'; read_only.require_read({call})"
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code], capture_output=True, text=True, check=False, cwd=SQLMAP
    )
    assert done.returncode == 2
    assert why in done.stderr.splitlines()[-1]


@pytest.mark.parametrize(("target", "status"), [("/items/delete?id=5", 2), ("/items?id=5", 0)])
def test_a_redirect_is_followed_only_to_a_reading_address(tmp_path, target, status):
    ((before, after),) = limit.PATCHES["lib/request/redirecthandler.py"]
    assert after.endswith(before)
    for name in ("read_only.py", "allowed_options.py"):
        (tmp_path / name).write_text((SQLMAP / name).read_text())
    code = f"""import types, urllib.error, urllib.request
_urllib = types.SimpleNamespace(request=urllib.request, error=urllib.error)
class Handler(urllib.request.HTTPRedirectHandler):
{after.replace("lib.request.read_only", "read_only")}        pass
request = urllib.request.Request("http://a.test/hop?id=5")
sent = Handler().redirect_request(request, None, 302, "", {{}}, "http://a.test{target}")
print(sent.full_url)
"""
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code], capture_output=True, text=True, check=False, cwd=tmp_path
    )
    assert done.returncode == status, done.stderr
    assert (target in done.stdout) is (status == 0)


def test_a_reading_request_passes():
    read_only = _load("read_only")
    read_only.require_read(
        "http://a.test/updated-items?q=how to delete&_method=get",
        {b"Cookie": b"a=1"},
        (None, None),
        "GET",
        None,
    )
    for address in (
        "/comment/commentList.asp?id=5",
        "/comment/getComments?id=5",
        "/upload/mobile/index.php?id=5",
        "/index.php?page_type=post&sort=new&email=a@a.test&tag=news",
    ):
        read_only.require_read(f"http://a.test{address}", {}, (None, None), "GET", None)
    assert read_only.NOUNS < read_only.WRITE_WORDS
    read_only.require_read("http://a.test/?method=get", {}, (None, None), "HEAD", "HEAD")


def test_sqlmap_gets_fields_and_the_safe_values_are_always_set(monkeypatch):
    monkeypatch.setenv("SQLMAP_RISK", "3")
    given = options.checked(
        ["-u", "http://a.test/?id=1", "-p", "id", "--level", "5", "--batch", "--dump", "-v", "0"]
    )
    assert given == {
        "url": "http://a.test/?id=1",
        "testParameter": "id",
        "level": 5,
        "threads": 1,
        "verbose": 0,
        "dumpTable": True,
        **options.FIXED,
    }
    assert "SQLMAP_RISK" not in options.os.environ


@pytest.mark.parametrize("option", [*options.VALUES, *options.FLAGS, "-u", "-v", "--level"])
@pytest.mark.parametrize(
    "smuggled", ["--suffix= OR 1=1", "--data=a=1", "-r/tmp/x", "\u4e00\u4e00risk=3"]
)
@pytest.mark.parametrize("joined", ["{0}{1}", "{0}={1}", "{0} {1}"])
def test_no_value_becomes_another_option(option, smuggled, joined):
    given = joined.format(option, smuggled)
    arguments = [option, smuggled] if joined == "{0} {1}" else [given]
    before = options.checked(TARGET)
    try:
        fields = options.checked([*TARGET, *arguments])
    except SystemExit as stopped:
        assert stopped.code == 2
        return
    changed = {name: value for name, value in fields.items() if before.get(name) != value}
    assert list(changed) == [options.VALUES[option][0]]
    assert smuggled in changed[options.VALUES[option][0]]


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
        "--answers=bypass=Y",
        "--answers=extending=N",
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
        "-v--suffix= OR 1=1",
        "-v--data=a=1",
        "-v",
        "-v7",
        "-D=",
        "-p=",
        "--string=",
        "--timeout=x",
        "--start=1;2",
        "--dump=x",
        "--tab",
        "\u2014data=a=1",
    ],
)
def test_any_other_option_stops_with_one_line(extra, capsys):
    with pytest.raises(SystemExit) as stopped:
        options.checked([*TARGET, extra])
    assert stopped.value.code == 2
    assert "sqlmap: error: " in capsys.readouterr().err


@pytest.mark.parametrize(
    ("extra", "only"),
    [
        ("--technique=E", "BE"),
        ("--technique=BEU", "BE"),
        ("--risk=2", "1"),
    ],
)
def test_a_choice_the_image_does_not_give_is_never_ignored(extra, only, capsys):
    with pytest.raises(SystemExit):
        options.checked([*TARGET, extra])
    assert f"is always {only} in this image, leave it out" in capsys.readouterr().err


def test_a_fixed_value_can_only_be_repeated():
    given = options.checked([*TARGET, "--risk=1", "--technique=BE"])
    assert given.items() >= options.FIXED.items()
    with pytest.raises(SystemExit):
        options.checked([*TARGET, "--risk=1", "--risk=2"])


@pytest.mark.parametrize(
    "question",
    [
        "do you want sqlmap to try to automatically bypass the WAF/IPS during the run? [Y/n] ",
        "do you want to include all tests for 'MySQL' extending provided level (1)? [Y/n]",
        "do you want to crack them via a dictionary-based attack? [Y/n/q]",
        "do you want to use common table existence check? [Y/n/q] ",
        "a question nobody has seen yet? [Y/n]",
    ],
)
def test_a_question_the_image_does_not_know_gets_a_no(question):
    assert {options.answered(question, yes_or_no=known) for known in (True, False)} == {"N"}


@pytest.mark.parametrize(
    "question",
    [
        "are you sure that you want to continue with further target testing? [Y/n] ",
        "Do you want to skip test payloads specific for other DBMSes? [Y/n]",
        "got a 302 redirect to 'http://a.test/x'. Do you want to follow? [Y/n] ",
        "how do you want to proceed? [(C)ontinue/(s)tring/(r)egex/(q)uit] ",
        "do you want sqlmap to consider provided column(s):\n[1] as LIKE column names (default)",
    ],
)
def test_a_known_question_keeps_the_answer_of_the_scanner(question):
    assert options.answered(question, yes_or_no="[Y/n]" in question) is None


def test_an_unknown_question_that_is_not_yes_or_no_stops_the_scan():
    code = (
        "import allowed_options as o; o.answered('which one?\\n[1] all', False); print('went on')"
    )
    asked = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code], cwd=SQLMAP, capture_output=True, text=True, check=False
    )
    assert asked.returncode == 2 and "went on" not in asked.stdout
    assert "Refused: sqlmap asks something" in asked.stdout


def test_every_question_goes_through_the_closed_list(sqlmap):
    assert _run(sqlmap).returncode == 0
    text = (sqlmap / "lib/core/common.py").read_text()
    assert text.index("retVal = answered(message, boolean)") < text.index(limit.ASK)


def test_no_firewall_probe_goes_out_and_a_blocked_test_is_not_tested(sqlmap):
    assert _run(sqlmap).returncode == 0
    checks = (sqlmap / "lib/controller/checks.py").read_text()
    assert (
        "    return None  # Added by Samtek: the check sends an attack text\n" + limit.PROBE
        in checks
    )
    playbook = SQLMAP.parents[1] / "strix/skills/tooling/sqlmap.md"
    blocked = playbook.read_text().split("Failure recovery:")[1].split("\n- ")[1]
    assert "WAF/IPS identified" in blocked and "403 (Forbidden)" in blocked
    assert "record the parameter as not\n  tested" in blocked


def test_the_image_limits_the_installed_scanner():
    text = (SQLMAP.parent / "Dockerfile").read_text()
    assert "python3 -I /usr/local/lib/recon/sqlmap/limit.py /usr/share/sqlmap\n" in text
