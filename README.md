# Rattestations

Rattestations lets a data owner check a program's formal guarantee and an AWS Nitro Enclave attestation before sending input.

1. [Copy stdin](docs/nitro.md) uses Rattle's `cat` program. Its contract limits reads to stdin and writes to stdout, and requires a complete copy on successful exit.
2. [Check capability delegation](docs/delegation.md) compares a proposed child lease with its parent. A child may drop permissions, shorten its lifetime and reduce its resource limits.

**Research prototype.** Use trusted build inputs and public test data. Rattle is a research preview with [known limitations](https://github.com/bufoverflow/rattle/blob/18a15e650a450f57bac0145cde74ff514463a1e9/rattle/docs/THREAT_MODEL.md).

## Get started

Use Git, Go 1.26 or later, Python 3.11 or later and Make. The local tests and Linux cross-build work without the Rattle compiler or an AWS account.

```sh
git clone --depth 1 https://github.com/bufoverflow/rattestations.git
cd rattestations
make test
make build
```

The build places the Linux x86-64 verifier, enclave shim and vsock relay in `build/`.
The tests use a signed AWS sample, simulated sessions and the demos' claim files. They do not run the Rattle prover.

## Build a proved program

Git pins the Rattle submodule to [v0.1.0-alpha.1](https://github.com/bufoverflow/rattle/releases/tag/v0.1.0-alpha.1) ([`18a15e650a45`](https://github.com/bufoverflow/rattle/commit/18a15e650a450f57bac0145cde74ff514463a1e9)).
Fetch it on the x86-64 Linux build host and verifier.

```sh
git submodule sync -- third_party/rattle
git submodule update --init -- third_party/rattle
git submodule status
```

### Install the released toolchain

On x86-64 Linux with AVX2, install the released compiler and both AnTT tools into the pinned checkout.
Run this from the Rattestations root on a fresh checkout. Keep the extracted archive and its notices in `build/`.

```sh
(
  set -eu
  pkg=rattle-toolchain-0.1.0-alpha.1-linux-x86_64
  mkdir -p build
  curl -fL "https://github.com/bufoverflow/rattle/releases/download/v0.1.0-alpha.1/$pkg.tar.gz" -o "build/$pkg.tar.gz"
  echo "f703349fc3cf89e08a3eba91b1bbd415f3500142abeb6021341010cf5cb964a9  build/$pkg.tar.gz" | sha256sum -c -
  tar -xzf "build/$pkg.tar.gz" -C build
  install -D "build/$pkg/rattle/build/rattle" third_party/rattle/rattle/build/rattle
  install -D -t third_party/rattle/antt/target/release "build/$pkg/antt/target/release/antt" "build/$pkg/antt/target/release/antt-core"
  make check-rattle
)
```

To build from source instead, follow [Rattle's bootstrap guide](https://github.com/bufoverflow/rattle/blob/18a15e650a450f57bac0145cde74ff514463a1e9/rattle/README.md#building-from-source) in `third_party/rattle/rattle`.
Check for `third_party/rattle/rattle/build/rattle` first. Bootstrapping takes hours.

### Prove the examples

The producer and Bazel replay verifier also need GCC and Bazel 9.3.1 or Bazelisk installed as `bazel`.
Run these commands from the Rattestations root.

```sh
make test
make prove
make prove TARGET=//tests/programs/cat:cat.o3
```

The [Bazel integration](integrations/rattle/attestation.bzl) exports the ELF, specification and proof inputs from the build.
Bazel loads the integration as an external repository and finds the local demo through its package path.
The verifier embeds its own copy of the integration and demo, and checks the submodule revision and working tree before replay.
Run `make build` after editing the demo.

For the second demo, `make check-delegate-policy` checks the decision and I/O theorems with just the [AnTT tools](#check-a-portable-certificate).
On a Linux host with Rattle and Bazel, `make test-delegate` requests a whole-program verdict and tests the resulting executable.

## Check a portable certificate

The portable workflow here covers `cat`. The [standalone checker](https://github.com/bufoverflow/rattle/blob/18a15e650a450f57bac0145cde74ff514463a1e9/rattle/certificates/README.md) rechecks AnTT modules and regenerates the exact ELF using Rattle's small backend.
This path needs the pinned definitions, AnTT tools and Bubblewrap on x86-64 Linux. The verifier can run offline without Bazel or a bootstrapped Rattle compiler.

```sh
make checker-tools    # Only if building the AnTT tools from source.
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

Check out the reviewed release in `third_party/rattle`. Update the submodule reference, documentation links, toolchain filename and SHA-256 together.
Run the tests and both proof builds on Linux. Review the new compiler, logic and library inputs before you replace any approved grants.
Keep deployment keys and verifier policies outside the repository.
