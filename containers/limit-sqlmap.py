"""Delete the sqlmap tests above risk 1 from the image.

Risk 2 adds queries built to be slow. Risk 3 adds OR conditions, which match every row when the
value lands in an UPDATE or DELETE. sqlmap raises its own risk in batch mode, and an agent can pass
any option, so the tests themselves are removed and a higher risk has nothing more to send.

Usage: limit-sqlmap.py PAYLOAD_DIR
"""
# ruff: noqa: INP001  (a standalone script the image build runs, not a package module)

import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def limit(directory: Path) -> int:
    removed = 0
    for path in sorted(directory.glob("*.xml")):
        tree = ET.parse(path)  # noqa: S314
        root = tree.getroot()
        for test in root.findall("test"):
            if (test.findtext("risk") or "").strip() != "1":
                root.remove(test)
                removed += 1
        root.insert(0, ET.Comment(" Modified by Samtek: tests above risk 1 removed. "))
        tree.write(path, encoding="UTF-8", xml_declaration=True)
    return removed


if __name__ == "__main__":
    count = limit(Path(sys.argv[1]))
    if not count:
        sys.exit("limit-sqlmap: no test above risk 1 found; has sqlmap moved its payloads?")
    sys.stdout.write(f"limit-sqlmap: removed {count} tests\n")
