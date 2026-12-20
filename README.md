# Rattestations

Rattestations lets a data owner check a program's formal guarantee and an AWS Nitro Enclave attestation before sending input.
The example uses Rattle's `cat` program. Its contract limits reads to stdin and writes to stdout, and requires a complete copy on successful exit.

**Research prototype.** Use trusted build inputs and public test data. Rattle is a research preview with [known limitations](https://github.com/bufoverflow/rattle/blob/cfe6a51a79b5478c3b6e23221cd446abaf035c18/rattle/docs/THREAT_MODEL.md).

## Get started

Use Git, Go 1.26 or later, Python 3.11 or later and Make. The local tests and Linux cross-build work without the Rattle compiler or an AWS account.

```sh
git clone --depth 1 https://github.com/bufoverflow/rattestations.git
cd rattestations
make test
make build
```

The build places the Linux x86-64 verifier, enclave shim and vsock relay in `build/`.
The tests use a signed AWS sample and simulated sessions. One integration test also reads Rattle's actual AnTT files when available.

## Build a proved program

Git pins [the Rattle fork](https://github.com/bufoverflow/rattle/tree/codex/portable-certificates) at [`cfe6a51a79b5`](https://github.com/bufoverflow/rattle/commit/cfe6a51a79b5478c3b6e23221cd446abaf035c18) as a submodule.
Fetch it on the x86-64 Linux build host and verifier.

```sh
git submodule sync -- third_party/rattle
git submodule update --init -- third_party/rattle
git submodule status
```

The producer and Bazel replay verifier follow [Rattle's bootstrap guide](https://github.com/bufoverflow/rattle/blob/cfe6a51a79b5478c3b6e23221cd446abaf035c18/rattle/README.md#building-from-source) in `third_party/rattle/rattle`.
Check for `third_party/rattle/rattle/build/rattle` first. Bootstrapping takes hours.
Then run these commands from the Rattestations root.

```sh
make test
make prove
make prove TARGET=//tests/programs/cat:cat.o3
```

The [Bazel integration](integrations/rattle/attestation.bzl) exports the ELF, specification and proof inputs from the build.
Bazel loads the integration as an external repository.
The verifier embeds its own copy of the integration and checks the submodule revision and working tree before replay.

## Check a portable certificate

The [standalone checker](https://github.com/bufoverflow/rattle/blob/cfe6a51a79b5478c3b6e23221cd446abaf035c18/rattle/certificates/README.md) rechecks AnTT modules and regenerates the exact ELF using Rattle's small backend.
This path needs the pinned definitions, AnTT tools and Bubblewrap on x86-64 Linux. The verifier can run offline without Bazel or a bootstrapped Rattle compiler.

```sh
make checker-tools    # Prepare the producer and verifier once.
make portable         # On the producer, export the cat example.
make check-portable   # On the verifier, check build/portable/{init,proof.cert}.
```

Use [the portable workflow](docs/nitro.md#portable-certificates) to package the image and pass `-bundle` to the verifier.
Keep the Bazel replay path for optimized builds.

## Choose a release policy

| Mode | What the data owner approves | What the verifier checks |
| --- | --- | --- |
| [Exact build](docs/nitro.md#launch-and-verify) | One release and its measurements | A checked certificate or a fresh local proof build, matching artifacts, the signed quote and the TLS key |
| [Proof-based authorization](docs/nitro.md#proof-based-authorization) | A program, action, reviewed guarantee, trusted dependencies and platform | The same property for each new build, plus its exact measurements, artifacts and attested TLS key |

See the [Nitro walkthrough](docs/nitro.md) for EIF packaging, launch and verification.

## Updating Rattle

Check out the reviewed upstream commit in `third_party/rattle`. Commit the updated submodule reference locally and update the documentation links.
Run the tests and both proof builds on Linux. Review the new compiler, logic and library inputs before you replace any approved grants.
Keep deployment keys and verifier policies outside the repository.
