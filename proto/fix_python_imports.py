"""Rewrite sibling top-level pb2 imports in generated Python stubs to package-relative imports."""

from __future__ import annotations

import pathlib
import re
import sys

MODULES = ("transparency_pb2", "control_pb2", "dataplane_pb2")
PATTERN = re.compile(
    r"^import (" + "|".join(MODULES) + r")( as [A-Za-z0-9_]+)?$",
    re.MULTILINE,
)


def main() -> None:
    proto_dir = pathlib.Path(sys.argv[1])
    for path in sorted(proto_dir.glob("*_pb2*.py*")):
        original = path.read_text(encoding="utf-8")
        updated = PATTERN.sub(r"from . import \1\2", original)
        if updated != original:
            path.write_text(updated, encoding="utf-8")


if __name__ == "__main__":
    main()
