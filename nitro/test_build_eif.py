import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import build_eif
else:
    import build_eif


def elf(segment=1, machine=62):
    # One program header followed by a single x86 instruction.
    header = struct.pack(
        "<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01", 2, machine, 1,
        0x400078, 64, 0, 0, 64, 56, 1, 0, 0, 0,
    )
    load = struct.pack("<IIQQQQQQ", segment, 5, 0, 0x400000, 0, 121, 121, 4096)
    return header + load + b"\xc3"


def unpack(archive):
    offset = 0
    entries = {}
    while True:
        header = archive[offset:offset + 110]
        if header[:6] != b"070701":
            raise ValueError("bad newc magic")
        mode = int(header[14:22], 16)
        size = int(header[54:62], 16)
        namesize = int(header[94:102], 16)
        start = offset + 110
        name = archive[start:start + namesize - 1].decode("ascii")
        if name == "TRAILER!!!":
            return entries
        start = (start + namesize + 3) & ~3
        entries[name] = (mode, archive[start:start + size])
        offset = (start + size + 3) & ~3


class BuildTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.args = argparse.Namespace(
            init=root / "init", shim=root / "shim", spec=root / "spec",
            proof=root / "proof", blobs=root / "blobs", out=root / "result",
            measure_only=False,
        )
        self.args.blobs.mkdir()
        for path in (self.args.init, self.args.shim, self.args.blobs / "init"):
            path.write_bytes(elf())
        (root / "main.rt").write_bytes(b"contract")
        (root / "Lib.antt").write_bytes(b"proof")
        exporter = Path(__file__).resolve().parents[1] / "integrations/rattle/attestation.py"
        self.export = [
            sys.executable, exporter, "init", "spec", "proof", "//example:app",
            "--spec", "main.rt", "--proofs", "Lib.antt",
        ]
        subprocess.run(self.export, cwd=root, check=True)
        (self.args.blobs / "nsm.ko").write_bytes(b"driver")
        (self.args.blobs / "cmdline").write_text("console=ttyS0\n")
        (self.args.blobs / "bzImage").write_bytes(b"kernel")

    def test_archive_layout_and_reproducibility(self):
        boot, app, policy, shim_digest = build_eif.ramdisks(self.args)
        self.args.init.chmod(0o700)
        (self.args.init.parent / "main.rt").touch()
        subprocess.run(self.export, cwd=self.args.init.parent, check=True)
        self.assertEqual((boot, app, policy, shim_digest), build_eif.ramdisks(self.args))
        self.assertEqual(set(unpack(boot)), {"dev", "init", "nsm.ko"})
        entries = unpack(app)
        self.assertEqual(shim_digest, hashlib.sha384(entries["rootfs/shim"][1]).hexdigest())
        self.assertEqual(entries["cmd"], (0o100644, b"/shim\n"))
        self.assertEqual(entries["env"], (0o100644, b"PATH=/\n"))
        self.assertEqual(entries["rootfs/init"], (0o100755, elf()))
        self.assertEqual(entries["rootfs/shim"], (0o100755, elf()))
        self.assertEqual(entries["rootfs/spec"], (0o100644, self.args.spec.read_bytes()))
        self.assertEqual(entries["rootfs/proof.cert"], (0o100644, self.args.proof.read_bytes()))
        with tarfile.open(self.args.proof) as proof:
            self.assertEqual(proof.extractfile("Lib.antt").read(), b"proof")
            self.assertEqual(json.load(proof.extractfile("verdict.json"))["target"], "//example:app")
        for name in ("dev", "proc", "run", "sys", "tmp", "var"):
            self.assertEqual(entries[f"rootfs/{name}"], (0o40755, b""))

    def test_invalid_artifacts(self):
        for binary in (b"", elf()[:100], elf()[:-1], elf(machine=183), elf(2), elf(3)):
            self.args.init.write_bytes(binary)
            with self.assertRaises(ValueError):
                build_eif.read_executable(self.args.init)
        with self.assertRaises(ValueError):
            build_eif.read_artifact(self.args.proof, 5)

    def test_mixed_build(self):
        self.args.init.write_bytes(elf() + b"unexpected")
        with self.assertRaisesRegex(ValueError, "verdict"):
            build_eif.ramdisks(self.args)
        self.args.init.write_bytes(elf())
        self.args.spec.write_bytes(b"different spec")
        with self.assertRaisesRegex(ValueError, "verdict"):
            build_eif.ramdisks(self.args)

    def test_rattle_static_pie(self):
        header = struct.pack(
            "<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01", 3, 62, 1,
            208, 64, 0, 0, 64, 56, 2, 0, 0, 0,
        )
        load = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, 209, 209, 4096)
        dynamic = struct.pack("<IIQQQQQQ", 2, 4, 176, 176, 176, 32, 32, 8)
        prefix = header + load + dynamic
        pie = prefix + struct.pack("<QQQQ", 0x6ffffffb, 0x08000000, 0, 0) + b"\xc3"
        self.args.init.write_bytes(pie)
        self.assertEqual(build_eif.read_executable(self.args.init), pie)
        self.args.init.write_bytes(prefix + struct.pack("<QQQQ", 1, 42, 0, 0) + b"\xc3")
        with self.assertRaisesRegex(ValueError, "shared library"):
            build_eif.read_executable(self.args.init)

    def measure(self):
        command = [sys.executable, "-I", build_eif.__file__, "--measure-only"]
        for name in ("init", "spec", "proof", "blobs", "shim"):
            command.extend([f"--{name}", getattr(self.args, name)])
        return json.loads(subprocess.check_output(command, env={"PATH": ""}))

    def test_measure_only_tracks_exact_shim_and_proof(self):
        original = self.measure()
        shim = elf() + b"new shim"
        self.args.shim.write_bytes(shim)
        changed = self.measure()
        self.assertEqual(changed["ShimSHA384"], hashlib.sha384(shim).hexdigest())
        (self.args.init.parent / "Lib.antt").write_bytes(b"new proof")
        subprocess.run(self.export, cwd=self.args.init.parent, check=True)
        updated = self.measure()
        self.assertEqual(updated["ShimSHA384"], changed["ShimSHA384"])
        for before, after in ((original, changed), (changed, updated)):
            self.assertEqual(before["Measurements"]["PCR1"], after["Measurements"]["PCR1"])
            for pcr in ("PCR0", "PCR2"):
                self.assertNotEqual(before["Measurements"][pcr], after["Measurements"][pcr])
        self.assertFalse(self.args.out.exists())

    def test_portable_proof_reference(self):
        target = "//tests/programs/cat:cat"
        spec = json.dumps({"format": "rattle-claim-v1", "target": target}).encode()
        self.args.spec.write_bytes(spec)
        reference = {
            "format": "rattle-cert-ref-v1",
            "backend": "rattle-mini-x86_64-linux-v1",
            "target": target,
            "init_sha384": hashlib.sha384(elf()).hexdigest(),
            "spec_sha384": hashlib.sha384(spec).hexdigest(),
            "certificate_sha384": hashlib.sha384(b"certificate A").hexdigest(),
        }

        def write(**changes):
            data = json.dumps(reference | changes, sort_keys=True, separators=(",", ":")).encode()
            self.args.proof.write_bytes(data)
            return data

        data = write()
        boot, app, policy, _ = build_eif.ramdisks(self.args)
        self.assertEqual(unpack(app)["rootfs/proof.cert"][1], data)
        self.assertEqual(policy["proof.cert"], data)
        original = self.measure()["Measurements"]
        write(certificate_sha384=hashlib.sha384(b"certificate B").hexdigest())
        updated = self.measure()["Measurements"]
        self.assertEqual(original["PCR1"], updated["PCR1"])
        for index in ("PCR0", "PCR2"):
            self.assertNotEqual(original[index], updated[index])
        for key in reference:
            write(**{key: "changed"})
            with self.assertRaises(ValueError):
                build_eif.ramdisks(self.args)
        write(extra="ignored")
        with self.assertRaises(ValueError):
            build_eif.ramdisks(self.args)

    def test_reference_from_pinned_checker(self):
        certificates = Path(__file__).resolve().parents[1] / "third_party/rattle/rattle/certificates"
        if not (certificates / "rattle-cert").is_file():
            self.skipTest("initialize the Rattle submodule for the certificate format test")
        # Use the real evidence writer and local claim, with a fixture ELF and
        # proof digest. This checks interoperability, not the proof itself.
        subprocess.run([sys.executable, "-I", "-B", "-c", """
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from certificate import ROOT, evidence, specification
out = Path(sys.argv[2])
evidence(out, specification(ROOT, "cat"), (out / "init").read_bytes(), "ab" * 48)
""", certificates, self.args.init.parent], check=True)
        self.args.proof = self.args.init.with_name("proof.ref")
        _, app, _, _ = build_eif.ramdisks(self.args)
        entries = unpack(app)
        self.assertEqual(entries["rootfs/proof.cert"][1], self.args.proof.read_bytes())
        self.assertEqual(entries["rootfs/spec"][1], self.args.spec.read_bytes())

    def test_measurements_and_atomic_output(self):
        def fake_build(command, **kwargs):
            self.assertEqual(command[0], "eif_build")
            self.assertEqual(command[command.index("--cmdline") + 1], "console=ttyS0")
            boot, app = [command[i + 1].read_bytes() for i, arg in enumerate(command)
                         if arg == "--ramdisk"]
            image = command[command.index("--output") + 1]
            image.write_bytes(b"EIF")
            prefix = b"kernelconsole=ttyS0" + boot
            for i, data in enumerate((prefix + app, prefix, app)):
                inner = hashlib.sha384(data).digest()
                measurements[f"PCR{i}"] = hashlib.sha384(bytes(48) + inner).hexdigest()

        def fake_describe(command):
            self.assertEqual(command[:3], ["nitro-cli", "describe-eif", "--eif-path"])
            if corrupt:
                measurements["PCR2"] = "01" * 48
            return json.dumps({"Measurements": measurements, "CheckCRC": True}).encode()

        measurements = {}
        with patch("subprocess.run", fake_build), patch("subprocess.check_output", fake_describe):
            corrupt = True
            with self.assertRaisesRegex(ValueError, "PCR2"):
                build_eif.build(self.args)
            self.assertFalse(self.args.out.exists())
            corrupt = False
            build_eif.build(self.args)
            with self.assertRaises(FileExistsError):
                build_eif.build(self.args)
        self.assertEqual((self.args.out / "app.eif").read_bytes(), b"EIF")
        policy = self.args.out / "policy"
        self.assertEqual((policy / "spec").read_bytes(), self.args.spec.read_bytes())
        self.assertEqual((policy / "proof.cert").read_bytes(), self.args.proof.read_bytes())
        self.assertEqual((policy / "init.sha384").read_text().strip(), hashlib.sha384(elf()).hexdigest())
        report = json.loads((policy / "measurements.json").read_bytes())
        self.assertEqual(report["Measurements"], measurements)
        self.assertEqual(self.measure()["Measurements"], measurements)


if __name__ == "__main__":
    unittest.main()
