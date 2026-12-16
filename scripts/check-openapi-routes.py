#!/usr/bin/env python3
"""Fail when the HTTP server routes and the OpenAPI document drift apart.

This intentionally uses only the Python standard library so it can run in CI
without installing another YAML dependency. It compares every method/path pair
registered with mux.HandleFunc in internal/api/server.go against the paths and
operations declared in internal/api/openapi.yaml.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SERVER_GO = ROOT / "internal/api/server.go"
OPENAPI_YAML = ROOT / "internal/api/openapi.yaml"
METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}


def server_routes() -> set[tuple[str, str]]:
    source = SERVER_GO.read_text()
    return set(re.findall(r'mux\.HandleFunc\("([A-Z]+)\s+([^"]+)"', source))


def openapi_routes() -> set[tuple[str, str]]:
    lines = OPENAPI_YAML.read_text().splitlines()
    routes: set[tuple[str, str]] = set()
    in_paths = False
    current_path = None
    for raw in lines:
        stripped = raw.strip()
        if not in_paths:
            if stripped == "paths:":
                in_paths = True
            continue
        if not stripped or stripped.startswith("#"):
            continue
        if not raw.startswith(" "):
            break
        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 2:
            match = re.match(r"^  (/\S+):\s*$", raw)
            current_path = match.group(1) if match else None
            continue
        if indent == 4 and current_path:
            match = re.match(r"^    (get|post|put|patch|delete|head|options):\s*$", raw)
            if match:
                routes.add((match.group(1).upper(), current_path))
    return routes


def main() -> int:
    documented = openapi_routes()
    registered = server_routes()
    missing = sorted(registered - documented)
    extra = sorted(documented - registered)
    if missing or extra:
        for method, path in missing:
            print(f"missing from OpenAPI: {method} {path}", file=sys.stderr)
        for method, path in extra:
            print(f"documented in OpenAPI but not registered: {method} {path}", file=sys.stderr)
        return 1
    print(f"OpenAPI route check passed: {len(registered)} routes match")
    return 0


if __name__ == "__main__":
    sys.exit(main())
