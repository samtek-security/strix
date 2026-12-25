"""Send one request with a body past the option list: the rule at the send place has to stop it."""
# ruff: noqa: INP001  (a standalone script for tool-smoke.sh, not a package module)

import runpy
import sys


ROOT = "/usr/share/sqlmap"
sys.path.insert(0, ROOT)
import allowed_options  # noqa: E402


checked = allowed_options.checked
allowed_options.checked = lambda arguments: checked(arguments) | {"data": "a=1"}
sys.argv = [f"{ROOT}/sqlmap.py", "-u", "http://127.0.0.1:9/?id=1"]
runpy.run_path(sys.argv[0], run_name="__main__")
