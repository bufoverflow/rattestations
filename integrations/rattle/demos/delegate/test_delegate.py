# SPDX-License-Identifier: Apache-2.0
"""Exercise a Linux delegate executable with one request per process."""

import os
import subprocess
import sys
import time
from typing import NamedTuple


class Lease(NamedTuple):
    secrets: int
    services: int
    files: int
    start: int
    end: int
    cpus: int
    memory: int
    actions: int


def cases():
    parent = Lease(0x85, 0x42, 1, 10, 90, 4, 128, 10)
    child = Lease(0x80, 0x02, 1, 20, 60, 2, 64, 5)
    request = bytes(parent + child)
    yield "narrower", request, b"1"
    yield "equal", bytes(parent + parent), b"1"
    yield "minimal", bytes(parent + Lease(0, 0, 0, 10, 11, 1, 1, 0)), b"1"
    maximum = Lease(255, 255, 2, 0, 255, 255, 255, 255)
    yield "maximal", bytes(maximum + maximum), b"1"
    yield "drop write", bytes(maximum + child), b"1"
    yield "no file access", bytes(parent._replace(files=0) + child), b"0"
    yield "both zero", bytes(parent._replace(actions=0) + child._replace(actions=0)), b"1"
    yield "zero budget", bytes(parent._replace(actions=0) + child), b"0"
    yield "unknown parent mode", bytes(parent._replace(files=3) + child), b"0"
    for name, change in [
        ("new secret", dict(secrets=0x02)),
        ("new service", dict(services=0x01)),
        ("write escalation", dict(files=2)),
        ("unknown child mode", dict(files=255)),
        ("early start", dict(start=9)),
        ("late end", dict(end=91)),
        ("empty interval", dict(end=20)),
        ("reversed interval", dict(end=19)),
        ("zero CPUs", dict(cpus=0)),
        ("excess CPUs", dict(cpus=5)),
        ("zero memory", dict(memory=0)),
        ("excess memory", dict(memory=129)),
        ("excess actions", dict(actions=11)),
    ]:
        yield name, bytes(parent + child._replace(**change)), b"0"
    for size in (0, 8, 15):
        yield f"short input ({size} bytes)", request[:size], b"0"
    yield "trailing byte", request + b"\0", b"0"
    yield "two requests", request * 2, b"0"
    yield "fragmented", request, b"1", 7
    yield "late trailing byte", request + b"\0", b"0", 16


def check(executable, name, request, expected, split=0):
    with subprocess.Popen([executable], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        try:
            if split:
                proc.stdin.write(request[:split])
                proc.stdin.flush()
                time.sleep(0.1)
            output, _ = proc.communicate(request[split:], timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            raise
    if proc.returncode or output != expected:
        raise AssertionError(f"{name} expected {expected!r}, got {output!r}, exit {proc.returncode}")


def check_io_errors(executable):
    # Keep the standard descriptors open, but make read and write fail.
    directory = os.open(".", os.O_RDONLY | os.O_DIRECTORY)
    try:
        read = subprocess.run([executable], stdin=directory, capture_output=True, timeout=10)
    finally:
        os.close(directory)
    if read.returncode != 1 or read.stdout:
        raise AssertionError("expected a read failure with no decision")
    with open("/dev/full", "wb") as sink:
        write = subprocess.run([executable], input=b"", stdout=sink, timeout=10)
    if write.returncode != 1:
        raise AssertionError("expected a write failure")


if __name__ == "__main__":
    executable, = sys.argv[1:]
    for case in cases():
        check(executable, *case)
    check_io_errors(executable)
    print("Delegation checks passed")
