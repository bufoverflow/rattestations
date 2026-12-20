# Rattle proofs in AWS Nitro Enclaves

This x86-64 Linux proof of concept binds a Rattle executable and its contracts to an AWS Nitro attestation.
The verifier checks the proof and the signed measurements before it sends application input over TLS 1.3.
The example uses [cat](https://github.com/bufoverflow/rattle/blob/51079fcb101cdf3c41ac8574f17c741d974c81a8/rattle/tests/programs/cat/src/main.rt), whose contract describes its reads and writes.

## What the verifier checks

Choose a proof path before you build the image. [Portable certificates](#portable-certificates) use the fork's small backend and both AnTT kernels.
The default Bazel replay path supports the original executable, including optimized builds.

### Bazel replay

The [Bazel aspect](../integrations/rattle/attestation.bzl) requires a whole-program verdict.
It rejects foreign binaries, unproved targets, extra axioms and excluded program modules.
It exports three files.

| File | Contents |
| --- | --- |
| `cat` | Exact Linux ELF from the Rattle verdict. The application sees this file as `/init`. |
| `cat.spec` (Φ) | Deterministic tar archive of the program sources with inline contracts and the files that Rattle reads for its specifications. |
| `cat.proof.cert` | Deterministic tar archive of the program's AnTT proof sources and `verdict.json`, which names the target and hashes the ELF and Φ. |

Rattle checks AnTT proofs as part of its [whole-program build](https://github.com/bufoverflow/rattle/blob/51079fcb101cdf3c41ac8574f17c741d974c81a8/rattle/bazel/proofs.bzl).
The certificate supplies the program's proof inputs. Replay also requires a trusted checkout with the dependencies and compiler.
The verifier rebuilds the approved target with a fresh Bazel output base before it requests a short-lived quote.
It compares the resulting artifacts with the local policy and the bytes from the enclave.
It never extracts an archive from the network.

### Shared attestation protocol

The AWS bootstrap runs as PID 1, loads the NSM driver and starts `/shim` inside the application root.
The shim opens a vsock listener on port 5000 and creates an Ed25519 key for each connection.
It requests a signed document from `/dev/nsm` with these fields.

| NSM field | Value |
| --- | --- |
| `nonce` | 32 random bytes from this verifier connection |
| `public_key` | 32 raw bytes of the ephemeral Ed25519 public key |
| `user_data` | 48 raw bytes of `SHA-384(Φ || SHA-384(init))` |

The signed commitment fits in `user_data`. PCR2 covers Φ, the ELF, the shim, the application layout and the proof archive or certificate reference.
The relay can read these public artifacts. Keep secrets out of source files and proofs.

The verifier pins the commercial AWS Nitro Root-G1 fingerprint and checks the X.509 path and COSE_Sign1 ES384 signature.
It requires the challenge, a timestamp at most 60 seconds old with five seconds of future tolerance, and nonzero PCR0, PCR1 and PCR2.
The exact-build policy requires PCR8 and a successful image signature check for signed images. A proof grant can require a specific PCR8.

TLS authenticates the enclave through possession of the signed key. This protocol uses a custom verifier for the AnTT check.
See [AWS document validation](https://docs.aws.amazon.com/enclaves/latest/user/verify-root.html) and [PCR definitions](https://docs.aws.amazon.com/enclaves/latest/user/set-up-attestation.html).

## Portable certificates

The pinned [Rattle checker](https://github.com/bufoverflow/rattle/blob/51079fcb101cdf3c41ac8574f17c741d974c81a8/rattle/certificates/README.md) checks an approved claim and a complete set of AnTT modules.
It runs [the rechecker](https://github.com/bufoverflow/rattle/blob/51079fcb101cdf3c41ac8574f17c741d974c81a8/rattle/bootstrap/recheck/README.md) with both kernels inside Bubblewrap.
The small backend regenerates the executable from the proved intermediate representation. The verifier requires an exact byte match.
The rechecker supports `Claim {0, 0}` and excludes async code, assembly functions and foreign functions.

### Prepare and export

Initialize [the pinned fork](../README.md#build-a-proved-program) on both x86-64 Linux machines.
Install Python 3.11 or newer, GNU utilities, Bash, Rust with the pinned toolchain and Bubblewrap with unprivileged user namespaces.
Build the checker tools on both hosts. Reserve disk and memory for proof rechecking, and enforce an external resource limit.

```sh
make checker-tools
make build
```

Only the producer needs a bootstrapped Rattle compiler and Bazel. Install the AWS image tools from [the build instructions](#build-the-example) on that host.
Run the following commands from the repository root.

```sh
make portable
bundle=build/portable
python3 nitro/build_eif.py --init "$bundle/init" --spec "$bundle/spec" \
  --proof "$bundle/proof.ref" --shim build/shim \
  --blobs /usr/share/nitro_enclaves/blobs --out build/portable-release
```

Deploy `build/portable-release/app.eif` and [start the relay](#launch-and-verify).
The image contains the regenerated ELF, a canonical claim manifest and the compact `proof.ref` in the existing `/proof.cert` slot.
The reference carries SHA-384 hashes of the entire certificate, ELF and claim manifest. PCR2 measures the reference.
The full certificate can exceed the 64 MiB evidence limit, so distribute it separately.

### Check and authorize

Transfer only `init` and the full `proof.cert` into `build/portable/` on the verifier.
Keep the kernel files, shim, checker and policy under the data owner's control.
The optional first command checks the certificate without connecting to Nitro.

```bash
make check-portable
verify=build/verify
common=(-bundle build/portable -target //tests/programs/cat:cat
        -blobs /usr/share/nitro_enclaves/blobs -shim build/shim -action copy-stdin)
"$verify" propose "${common[@]}" > cat.proposed.json
cat cat.proposed.json
```

Review the [approved claim](https://github.com/bufoverflow/rattle/blob/51079fcb101cdf3c41ac8574f17c741d974c81a8/rattle/bootstrap/recheck/claims/cat.antt), its definitions, platform and grant before installation.
Portable grants pin the claim manifest, Rattle revision and hashes of both local AnTT binaries.
After updating the Rattle pin, review and reissue portable grants even if the checker code is unchanged.
A grant issued for Bazel replay cannot authorize the portable path.

```bash
install -m 600 cat.proposed.json cat.approved.json
"$verify" check "${common[@]}" -proof-policy cat.approved.json
printf 'hello\n' | "$verify" authorize "${common[@]}" -proof-policy cat.approved.json -addr 127.0.0.1:5000
```

For an exact release, transfer the trusted `build/portable-release/policy/` through the data owner's policy store.
Use the same bundle with the original release command.

```sh
printf 'hello\n' | build/verify -bundle build/portable -target //tests/programs/cat:cat \
  -policy build/portable-release/policy -addr 127.0.0.1:5000
```

Each invocation rechecks the proof before requesting a nonce. The verifier uses only the checker's output copies for measurements and evidence comparison.
A missing tool, failed proof, stale grant or mismatched ELF stops the operation.
The verifier rejects `-workspace` with `-bundle`. It never falls back to replay on a failed certificate.

## Build the example

On the trusted x86-64-v3 Linux build host and verifier, [initialize the pinned dependency](../README.md#build-a-proved-program).
Follow the [Rattle bootstrap instructions](https://github.com/bufoverflow/rattle/blob/51079fcb101cdf3c41ac8574f17c741d974c81a8/rattle/README.md#building-from-source) in `third_party/rattle/rattle` on both.
Pin the checkout, compiler, Python 3, Go 1.26 or later, Bazel, AWS tools and kernel blobs across builds.
Install `nitro-cli` and the [AWS EIF builder](https://github.com/aws/aws-nitro-enclaves-image-format/tree/v0.8.1/eif_build) on the build host.
The builder accepts explicit ramdisks, which lets the packager fix every CPIO entry.

```sh
cargo install --git https://github.com/aws/aws-nitro-enclaves-image-format --tag v0.8.1 eif_build
```

Start at the repository root. The `checked=off` flag [disables imports of prechecked release results](https://github.com/bufoverflow/rattle/blob/51079fcb101cdf3c41ac8574f17c741d974c81a8/rattle/bazel/checked.bzl).
Rattle checks the proofs locally.

```sh
make build
make prove
program=third_party/rattle/rattle/bazel-bin/tests/programs/cat/cat
python3 nitro/build_eif.py --init "$program" --spec "$program.spec" \
  --proof "$program.proof.cert" --shim build/shim \
  --blobs /usr/share/nitro_enclaves/blobs --out build/release
```

Use a new output directory for each build. The packager sets the build time and archive timestamps to the Unix epoch.
It checks PCR0–2 independently against `nitro-cli describe-eif` before it publishes the directory.
The blobs directory must contain `bzImage`, `cmdline`, `init` and `nsm.ko` from the same x86-64 release.

Keep `build/release/policy/` in the verifier's trusted store. It contains `measurements.json`, `init.sha384`, `spec` and `proof.cert`.
For a signed EIF, refresh `measurements.json` from the final image with `nitro-cli describe-eif` on the trusted builder.

## Launch and verify

Copy `build/release/app.eif` and `build/relay` to the Nitro-enabled EC2 parent.
Start the enclave with a free CID and enough memory for the program. Debug mode produces zero PCRs.

```sh
nitro-cli run-enclave --eif-path app.eif --enclave-cid 16 --cpu-count 2 --memory 1024
./relay -cid 16 -listen 127.0.0.1:5000
```

Forward the parent port from the verifier. Substitute the EC2 SSH destination for `parent`.

```sh
ssh -N -L 5000:127.0.0.1:5000 parent
```

In another terminal, run the verifier from the trusted repository root.
Use the `verify` binary and policy from the trusted build.

```sh
printf 'hello\n' | build/verify -addr 127.0.0.1:5000 \
  -target //tests/programs/cat:cat -policy build/release/policy
```

Expect `hello` on standard output. Build logs and errors go to standard error.
By default the verifier checks that the submodule matches the commit in the Rattestations checkout and that Git reports a clean tree.
The local compiler and ignored build configuration remain trusted.
An explicit `-workspace` selects a separate trusted Rattle Bazel workspace and bypasses the submodule check.

Each connection supports one request and response, up to 16 MiB each.
The shim runs `/init` as UID and GID 65534 with a one-minute timeout.
Any client with access to the relay can invoke the application.

## Proof-based authorization

The data owner can approve a property once and use it to decide which builds may receive input.
The example grants `copy-stdin` to the `cat` crate. Each successful invocation sends one request.
The verifier controls data release. It does not control who can connect to the relay.

Review [the theorem](https://github.com/bufoverflow/rattle/blob/51079fcb101cdf3c41ac8574f17c741d974c81a8/rattle/tests/programs/cat/proofs/Guarantee.antt) and [the I/O specification](https://github.com/bufoverflow/rattle/blob/51079fcb101cdf3c41ac8574f17c741d974c81a8/rattle/tests/programs/cat/specs/Lib.antt).
The theorem identifies the generated `main-guarantee` with the reviewed contract.

The program may only read stdin and write stdout. Output follows the input in order, at most 4,096 bytes behind.
A successful exit requires a complete copy. The contract allows I/O failure and does not guarantee termination.
Use public sample data here because `cat` returns its input.

### Approve the example

Run these Bash commands from the repository root on the trusted verifier.
Use the shim and kernel files from the build above. The verifier only needs Python and the Rattle build tools to calculate measurements.

```bash
verify=build/verify
common=(-blobs /usr/share/nitro_enclaves/blobs -shim build/shim)
"$verify" propose "${common[@]}" -target //tests/programs/cat:cat \
  -action copy-stdin > cat.proposed.json
cat cat.proposed.json
```

`propose` rebuilds the program and writes a draft grant. It grants no access on its own.
Review the program, action, file hashes, PCR1 and shim hash.
To require an image signer, pass `-pcr8` with its expected 96 hex digits when you propose the grant.
The default `any` accepts signed or unsigned images.

```bash
install -m 600 cat.proposed.json cat.approved.json
candidate=("${common[@]}" -proof-policy cat.approved.json -target //tests/programs/cat:cat.o3)
"$verify" check "${candidate[@]}" -action copy-stdin
```

`check` replays the optimized build and prints its expected PCRs. It needs no enclave, reads no stdin and opens no relay connection.
Try the same check with `-action export-key`. It should exit with a denial.

### Release input to the optimized build

Build a second image from the repository root.

```sh
make prove TARGET=//tests/programs/cat:cat.o3
program=third_party/rattle/rattle/bazel-bin/tests/programs/cat/cat.o3
python3 nitro/build_eif.py --init "$program" --spec "$program.spec" \
  --proof "$program.proof.cert" --shim build/shim \
  --blobs /usr/share/nitro_enclaves/blobs --out build/optimized
```

Launch that EIF and forward the port as before. In the verifier shell, run

```bash
printf 'hello\n' | "$verify" authorize "${candidate[@]}" -action copy-stdin -addr 127.0.0.1:5000
```

`authorize` repeats the build and policy checks independently. It derives PCR0 and PCR2 from the candidate's exact files.
It checks the fresh Nitro quote, matches all three artifacts and authenticates the TLS key. Only then does it read stdin.
The expected response is `hello`. A quote from the original build fails if its measurements differ.

### What the grant trusts

The [authorization aspect](../integrations/rattle/attestation.bzl) records the checked `Guarantee.antt` and the program's specification inputs.
`@trusted-inputs` covers the Rattle compiler, logic hashes and transitive library sources, specifications and proofs.
Changes to these files require review, even for equivalent wording.
The application implementation and supporting proofs may change if the new whole-program verdict still proves the approved claim.
The verifier compares exact file hashes. A reviewer must establish that the theorem states the intended property.

Keep the grant, action selection, Bazel rules, build configuration and tools under the data owner's control.
Bazel executes local build instructions. Never use a peer's workspace, policy or choice of action.
The action names a local release decision. The verifier does not issue a transferable token or change AWS KMS permissions.

## Wire format and trust assumptions

The verifier sends the raw nonce. The shim returns four frames in order, each with a big-endian 32-bit byte length.

| Frame | Maximum |
| --- | --- |
| COSE_Sign1 document | 16 KiB |
| Φ | 16 MiB |
| Replay archive or portable proof reference | 64 MiB |
| ELF | 64 MiB |

TLS 1.3 then starts on the same stream. The request and response use the same length prefix inside TLS.
The relay only copies bytes.

The proof covers the Rattle child under its [machine assumptions](https://github.com/bufoverflow/rattle/blob/51079fcb101cdf3c41ac8574f17c741d974c81a8/rattle/compiler/backend/refinement/README.md).
The trusted base also includes Nitro, the kernel, AWS bootstrap, Go shim, verifier and build tools.
Rattle assumes Linux 6.18 behavior. The [AWS x86-64 kernel configuration](https://github.com/aws/aws-nitro-enclaves-cli/blob/main/blobs/x86_64/bzImage.config) identifies Linux 4.14.256.
Compatibility with that model remains an assumption for each kernel and processor.
Review the [research preview's known holes](https://github.com/bufoverflow/rattle/blob/51079fcb101cdf3c41ac8574f17c741d974c81a8/rattle/docs/THREAT_MODEL.md) before you rely on the verdict.

## Local checks

Run these commands from the repository root.

```sh
go test -v -run 'TestProofAuthorization|TestExportCatClaims' ./cmd/verify
make test
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go vet ./...
make build
```

The policy tests use synthetic claims and measurements. The exporter test uses the actual AnTT files if the submodule is present.
Neither runs the prover.

The signature tests use an [AWS-signed debug document](https://github.com/aws-samples/aws-iot-validate-enclave-attestation/blob/main/validate_doc/att_doc_sample.bin) at its historical issue time.
The session tests substitute the NSM boundary and use real TLS. The packaging tests simulate the AWS commands.
A live run needs a proved executable, AWS image tools and a Nitro-enabled parent.
