# SPDX-License-Identifier: Apache-2.0
"""Record the checked main guarantee, specification files and trusted dependencies."""

import argparse
import hashlib
import json
from pathlib import Path


def digest(path):
    h = hashlib.sha384()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("claims", type=Path, nargs="+")
    parser.add_argument("--trusted", type=Path, nargs="+", required=True)
    args = parser.parse_args()
    claims = {str(path): digest(path) for path in args.claims}
    # Canonical name/hash pairs bind additions, removals and renamed dependencies.
    inputs = sorted((str(path), digest(path)) for path in args.trusted)
    encoded = json.dumps(inputs, separators=(",", ":")).encode("ascii")
    claims["@trusted-inputs"] = hashlib.sha384(encoded).hexdigest()
    args.output.write_text(json.dumps(claims, sort_keys=True), encoding="ascii")


if __name__ == "__main__":
    main()
