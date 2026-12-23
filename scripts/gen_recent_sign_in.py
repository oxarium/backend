#!/usr/bin/env python3
"""Writes tests/recent_sign_in.json: every operation of the contract's openapi.yaml whose
problem codes include `recent_sign_in_required` (README "Recent sign-in"). The test
`tests/recent_sign_in.rs` walks the list. Run from backend/ after the contract changes:
`python3 scripts/gen_recent_sign_in.py` (reads ../contract; needs PyYAML)."""

import json
import os

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
CONTRACT = os.path.join(os.path.dirname(BACKEND), "contract")


def main():
    with open(os.path.join(CONTRACT, "openapi.yaml"), encoding="utf-8") as f:
        spec = yaml.safe_load(f)
    operations = []
    for path, item in spec.get("paths", {}).items():
        for method in ("get", "post", "put", "patch", "delete"):
            op = item.get(method)
            if op and "recent_sign_in_required" in (op.get("x-problem-codes") or []):
                operations.append({"method": method.upper(), "path": path})
    operations.sort(key=lambda o: (o["path"], o["method"]))
    out = {
        "about": "Operations that need a recent sign-in, from openapi.yaml (scripts/gen_recent_sign_in.py).",
        "operations": operations,
    }
    with open(os.path.join(BACKEND, "tests", "recent_sign_in.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
        f.write("\n")


if __name__ == "__main__":
    main()
