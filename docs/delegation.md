# Check capability delegation

Can an agent give a worker read access to a file and two CPUs? What if the worker also asks to write?
The [Rattle checker](../integrations/rattle/demos/delegate/src/main.rt) makes one decision per invocation.
It models a small part of [MVM's child authority check](https://github.com/tinylabscom/mvm/blob/main/crates/mvm-hostd/src/actor_authority.rs) with a fixed binary format.

## Try it

From the repository root, [initialize the pinned checkout and install the release](../README.md#build-a-proved-program).
The policy check only needs AnTT. To build those tools from source instead, run `make checker-tools` first.

```sh
make check-delegate-policy
```

The [decision theorem](../integrations/rattle/demos/delegate/proofs/Attenuation.antt) proves both directions.
The computed answer is `1` exactly when the [policy](../integrations/rattle/demos/delegate/specs/Policy.antt) holds.
For example, checking each bit matters because a request for mask `0x02` is numerically smaller than `0x80` but asks for a different secret.
The [I/O theorem](../integrations/rattle/demos/delegate/proofs/Events.antt) shows that every successful history satisfying the contract writes exactly one decision byte for the bytes read.
The standalone target uses a fresh cache and runs both AnTT kernels. See `build/delegate-claims.log` for the checked definitions and assumptions.
The remaining modules in `proofs/` use compiler-generated goals. A whole-program verdict additionally checks that the executable satisfies the contract.

On an x86-64 Linux host with Rattle and Bazel, run the full demo.

```sh
make test-delegate
program=third_party/rattle/rattle/bazel-bin/demos/delegate/delegate
python3 - "$program" <<'PY'
import subprocess, sys

parent = bytes([0x85, 0x42, 1, 10, 90, 4, 128, 10])
for mode in (1, 2):
    child = bytes([0x80, 0x02, mode, 20, 60, 2, 64, 5])
    reply = subprocess.check_output([sys.argv[1]], input=parent + child, timeout=5)
    print(mode, reply.decode())
PY
```

Expect `1 1` for read access and `2 0` for the attempted write upgrade.
`make test-delegate` runs `make prove TARGET=//demos/delegate:delegate` and then [tests the binary](../integrations/rattle/demos/delegate/test_delegate.py), including fragmented and oversized requests.

## Wire format

Send exactly 16 raw bytes on stdin and close it. Bytes 0–7 describe the parent, bytes 8–15 the child.
Each value is one unsigned byte. Both leases refer to the same file, secret slots, service slots, time origin and resource units.

| Offset in each lease | Field | Rule |
| --- | --- | --- |
| 0 | Secret mask | Every set child bit must be set in the parent. |
| 1 | Service mask | Same test, independent of secrets. |
| 2 | File access | 0 none, 1 read, 2 read and write. Both modes must be valid and the child mode cannot exceed the parent's. |
| 3–4 | Start and end ticks | The child's half-open interval must be nonempty and contained in the parent's. |
| 5 | CPUs | At least one, up to the parent's limit. |
| 6 | Memory units | At least one, up to the parent's limit. |
| 7 | Actions | At most the parent's limit. Zero permits no actions. |

On success stdout contains one ASCII byte without a newline, `1` for allow or `0` for deny.
Short input and extra bytes mean deny. The checker stops after the seventeenth byte.
Only accept an exact `1` with exit status zero. Treat timeouts, I/O failures and all other responses as denials.
The [I/O contract](../integrations/rattle/demos/delegate/specs/Lib.antt) ties each permitted write to the input and the decision.
It makes no promise that a blocking read or write will finish.

## Use with Rattestations

Use [Bazel replay and the Nitro walkthrough](nitro.md#build-the-example). Run `make build` to embed the reviewed demo in the verifier.
Package `$program`, `$program.spec` and `$program.proof.cert` from the build above.
Use `-target //demos/delegate:delegate -action check-delegation` for `propose`, `check` and `authorize`, with a separate grant.
Review [the main guarantee](../integrations/rattle/demos/delegate/proofs/Guarantee.antt) and both specification files before approving it.
The verifier's grant controls release of the 16 bytes. The checker then decides whether the proposed delegation fits.

The caller must supply an authentic parent, check the current time, reserve shared budgets across siblings atomically and enforce the result.
The checker has no state, issues no credentials and does not launch a VM. Use public test data.
