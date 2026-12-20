# SPDX-License-Identifier: Apache-2.0
"""Serialize the program's AnTT inputs after Rattle has published its verdict."""

import argparse
import hashlib
import io
import json
from pathlib import Path
import tarfile


def archive(output, sources, manifest=None):
    # TarInfo's fixed defaults keep ownership, modes and timestamps independent
    # of the checkout. Never preserve Bazel sandbox symlinks.
    with tarfile.open(output, "w", format=tarfile.PAX_FORMAT) as bundle:
        if manifest is not None:
            data = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
            entry = tarfile.TarInfo("verdict.json")
            entry.size = len(data)
            bundle.addfile(entry, io.BytesIO(data))
        for path in sources:
            entry = tarfile.TarInfo(path.as_posix())
            entry.size = path.stat().st_size
            with path.open("rb") as source:
                bundle.addfile(entry, source)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("init", type=Path)
    parser.add_argument("spec_out", type=Path)
    parser.add_argument("proof_out", type=Path)
    parser.add_argument("target")
    parser.add_argument("--spec", nargs="+", required=True, type=Path)
    parser.add_argument("--proofs", nargs="*", required=True, type=Path)
    args = parser.parse_args()
    archive(args.spec_out, args.spec)
    archive(args.proof_out, args.proofs, {
        "format": "rattle-attestation-v1",
        "target": args.target,
        "init_sha384": hashlib.sha384(args.init.read_bytes()).hexdigest(),
        "spec_sha384": hashlib.sha384(args.spec_out.read_bytes()).hexdigest(),
    })


if __name__ == "__main__":
    main()
