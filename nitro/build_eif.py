#!/usr/bin/env python3
"""Measure an x86-64 Rattle image locally or build and check its AWS Nitro EIF."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import tarfile
import tempfile


MIB = 1024 * 1024
ELF_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
PROGRAM_HEADER = struct.Struct("<IIQQQQQQ")


def read_artifact(path, limit):
    with path.open("rb") as source:
        data = source.read(limit + 1)
    if not 0 < len(data) <= limit:
        raise ValueError(f"{path} must contain between 1 and {limit} bytes")
    return data


def read_executable(path):
    data = read_artifact(path, 64 * MIB)
    if len(data) < ELF_HEADER.size:
        raise ValueError(f"{path} has a truncated ELF header")
    ident, kind, machine, version, entry, offset, _, _, size, stride, count, *_ = (
        ELF_HEADER.unpack_from(data)
    )
    if (
        not ident.startswith(b"\x7fELF\x02\x01\x01")
        or kind not in (2, 3)  # ET_EXEC or position-independent executable
        or machine != 62  # EM_X86_64
        or version != 1
        or size != ELF_HEADER.size
        or stride != PROGRAM_HEADER.size
        or offset < size
        or offset + count * stride > len(data)
    ):
        raise ValueError(f"{path} must be a little-endian x86-64 ELF executable")
    executable_entry = False
    for index in range(count):
        segment, flags, start, address, _, filesz, memsz, _ = PROGRAM_HEADER.unpack_from(
            data, offset + index * stride
        )
        if segment == 3:  # PT_INTERP
            raise ValueError(f"{path} must be statically linked without a dynamic loader")
        if segment == 2:  # Rattle's static PIE has PT_DYNAMIC for its own relocations.
            if start + filesz > len(data) or filesz % 16:
                raise ValueError(f"{path} has an invalid ELF dynamic table")
            table = memoryview(data)[start:start + filesz]
            for tag, _ in struct.iter_unpack("<QQ", table):
                if tag == 0:  # DT_NULL
                    break
                if tag == 1:  # DT_NEEDED
                    raise ValueError(f"{path} depends on a shared library")
            else:
                raise ValueError(f"{path} has an unterminated ELF dynamic table")
        if segment == 1:  # PT_LOAD
            if filesz > memsz or start + filesz > len(data):
                raise ValueError(f"{path} has an invalid ELF load segment")
            if flags & 1 and address <= entry < address + filesz:
                executable_entry = True
    if not executable_entry:
        raise ValueError(f"{path} has no file-backed executable entry point")
    return data


def newc(entries):
    """Write Linux newc with fixed inodes, zero owners, devices and mtime."""
    archive = bytearray()
    for inode, name in enumerate([*sorted(entries), "TRAILER!!!"], start=1):
        mode, data = entries.get(name, (0, b""))
        filename = name.encode("ascii") + b"\0"
        links = 2 if stat.S_ISDIR(mode) else 1
        fields = (inode, mode, 0, 0, links, 0, len(data), 0, 0, 0, 0, len(filename), 0)
        archive.extend(b"070701")
        archive.extend("".join(f"{field:08x}" for field in fields).encode("ascii"))
        archive.extend(filename)
        archive.extend(bytes(-len(archive) % 4))
        archive.extend(data)
        archive.extend(bytes(-len(archive) % 4))
    archive.extend(bytes(-len(archive) % 512))
    return archive


def references(args):
    """Catch mixed build outputs before measuring them. The verifier replays the proof."""
    init = read_executable(args.init)
    spec = read_artifact(args.spec, 16 * MIB)
    proof = read_artifact(args.proof, 64 * MIB)
    if proof.startswith(b"{"):
        # Portable certificates travel separately. Only the checker's canonical
        # reference enters the ramdisk, so proof size cannot enlarge the quote.
        if len(proof) > 4096:
            raise ValueError("oversized certificate reference")
        verdict = json.loads(proof)
        claim = json.loads(spec)
        if (
            set(verdict) != {"format", "backend", "target", "init_sha384", "spec_sha384", "certificate_sha384"}
            or json.dumps(verdict, sort_keys=True, separators=(",", ":")).encode() != proof
            or verdict["format"] != "rattle-cert-ref-v1"
            or verdict["backend"] != "rattle-mini-x86_64-linux-v1"
            or not isinstance(claim, dict) or claim.get("format") != "rattle-claim-v1"
            or not isinstance(verdict["target"], str) or verdict["target"] != claim.get("target")
            or not isinstance(verdict["certificate_sha384"], str)
            or not re.fullmatch(r"[a-f0-9]{96}", verdict["certificate_sha384"])
        ):
            raise ValueError("invalid portable certificate reference")
    else:
        with tarfile.open(fileobj=io.BytesIO(proof), mode="r:") as archive:
            entry = archive.next()
            if not entry or entry.name != "verdict.json" or not entry.isfile() or entry.size > 4096:
                raise ValueError("missing Rattle verdict manifest")
            verdict = json.load(archive.extractfile(entry))
        if not isinstance(verdict, dict) or verdict.get("format") != "rattle-attestation-v1":
            raise ValueError("unsupported Rattle verdict manifest")
    if (
        verdict.get("init_sha384") != hashlib.sha384(init).hexdigest()
        or verdict.get("spec_sha384") != hashlib.sha384(spec).hexdigest()
    ):
        raise ValueError("Rattle verdict does not match the supplied ELF and specification")
    return init, spec, proof


def ramdisks(args):
    init, spec, proof = references(args)
    shim = read_executable(args.shim)
    directory = (stat.S_IFDIR | 0o755, b"")
    executable = stat.S_IFREG | 0o755
    regular = stat.S_IFREG | 0o644
    bootstrap = newc({
        "dev": directory,
        "init": (executable, read_executable(args.blobs / "init")),
        "nsm.ko": (executable, read_artifact(args.blobs / "nsm.ko", 64 * MIB)),
    })
    # AWS init reads cmd and env before it chroots into /rootfs and execs cmd.
    app = newc({
        "cmd": (regular, b"/shim\n"),
        "env": (regular, b"PATH=/\n"),
        "rootfs": directory,
        **{f"rootfs/{name}": directory for name in ("dev", "proc", "run", "sys", "tmp", "var")},
        "rootfs/init": (executable, init),
        "rootfs/shim": (executable, shim),
        "rootfs/spec": (regular, spec),
        "rootfs/proof.cert": (regular, proof),
    })
    policy = {
        "spec": spec,
        "proof.cert": proof,
        "init.sha384": (hashlib.sha384(init).hexdigest() + "\n").encode("ascii"),
    }
    return bootstrap, app, policy, hashlib.sha384(shim).hexdigest()


def pcr(*parts):
    digest = hashlib.sha384()
    for part in parts:
        digest.update(part)
    return hashlib.sha384(bytes(48) + digest.digest()).hexdigest()


def build(args):
    if args.out is not None and os.path.lexists(args.out):
        raise FileExistsError(f"{args.out} already exists")
    kernel = args.blobs / "bzImage"
    cmdline = (args.blobs / "cmdline").read_text(encoding="utf-8").strip()
    bootstrap, app, policy, shim_digest = ramdisks(args)
    boot_parts = (kernel.read_bytes(), cmdline.encode("utf-8"), bootstrap)
    expected = {"PCR0": pcr(*boot_parts, app), "PCR1": pcr(*boot_parts), "PCR2": pcr(app)}
    if args.measure_only:
        print(json.dumps({"Measurements": expected, "ShimSHA384": shim_digest}))
        return

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.out.parent) as staging:
        work = Path(staging)
        output = work / "image"
        output.mkdir()
        image = output / "app.eif"
        (work / "bootstrap.cpio").write_bytes(bootstrap)
        (work / "app.cpio").write_bytes(app)
        subprocess.run([
            "eif_build", "--arch", "x86_64", "--kernel", kernel, "--cmdline", cmdline,
            "--build-time", "1970-01-01T00:00:00Z",
            "--ramdisk", work / "bootstrap.cpio", "--ramdisk", work / "app.cpio",
            "--output", image,
        ], check=True, stdout=subprocess.DEVNULL)
        result = subprocess.check_output(["nitro-cli", "describe-eif", "--eif-path", image])
        report = json.loads(result)
        if not isinstance(report, dict) or report.get("CheckCRC", True) is not True:
            raise ValueError("nitro-cli returned an invalid EIF or CRC")
        measured = report.get("Measurements")
        for key, value in expected.items():
            if not isinstance(measured, dict) or measured.get(key) != value:
                raise ValueError(f"{key} from nitro-cli differs from the packaged inputs")
        policy["measurements.json"] = result
        (output / "policy").mkdir()
        for name, data in policy.items():
            (output / "policy" / name).write_bytes(data)
        output.rename(args.out)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("init", "shim", "spec"):
        parser.add_argument(f"--{name}", type=Path, required=True, metavar="FILE")
    parser.add_argument("--proof", type=Path, required=True, metavar="FILE",
                        help="Bazel replay archive or portable checker's proof.ref")
    parser.add_argument("--blobs", type=Path, required=True, help="AWS x86_64 Nitro CLI blobs")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out", type=Path, help="new output directory")
    mode.add_argument("--measure-only", action="store_true",
                      help="print PCR0–2 and the shim SHA-384 as JSON without building an EIF")
    try:
        build(parser.parse_args())
    except (OSError, ValueError, tarfile.TarError, subprocess.CalledProcessError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
