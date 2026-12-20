# Rattle proofs in AWS Nitro Enclaves

This x86-64 Linux proof of concept binds a Rattle executable and its contracts to an AWS Nitro attestation.
The verifier checks the proof and the signed measurements before it sends application input over TLS 1.3.
The example uses [cat](../../rattle/tests/programs/cat/src/main.rt), whose contract describes its reads and writes.

## What the verifier checks

The [Bazel aspect](../../rattle/bazel/attestation.bzl) requires a whole-program verdict.
It rejects foreign binaries, unproved targets, extra axioms and excluded program modules.
It exports three files.

| File | Contents |
| --- | --- |
| `cat` | Exact Linux ELF from the Rattle verdict. The application sees this file as `/init`. |
| `cat.spec` (Φ) | Deterministic tar archive of the program sources with inline contracts and the files that Rattle reads for its specifications. |
| `cat.proof.cert` | Deterministic tar archive of the program's AnTT proof sources and `verdict.json`, which names the target and hashes the ELF and Φ. |

Rattle checks AnTT proofs as part of its [whole-program build](../../rattle/bazel/proofs.bzl).
The certificate supplies the program's proof inputs. Replay also requires a trusted checkout with the dependencies and compiler.
The verifier rebuilds the approved target with a fresh Bazel output base before it requests a short-lived quote.
It compares the resulting artifacts with the local policy and the bytes from the enclave.
It never extracts an archive from the network.

The AWS bootstrap runs as PID 1, loads the NSM driver and starts `/shim` inside the application root.
The shim opens a vsock listener on port 5000 and creates an Ed25519 key for each connection.
It requests a signed document from `/dev/nsm` with these fields.

| NSM field | Value |
| --- | --- |
| `nonce` | 32 random bytes from this verifier connection |
| `public_key` | 32 raw bytes of the ephemeral Ed25519 public key |
| `user_data` | 48 raw bytes of `SHA-384(Φ || SHA-384(init))` |

The signed commitment fits in `user_data`. PCR2 covers the full proof archive, Φ, the ELF, the shim and the application layout.
The relay can read these public artifacts. Keep secrets out of source files and proofs.

The verifier pins the commercial AWS Nitro Root-G1 fingerprint and checks the X.509 path and COSE_Sign1 ES384 signature.
It requires the challenge, a timestamp at most 60 seconds old with five seconds of future tolerance, and nonzero PCR0, PCR1 and PCR2.
A signed image also requires PCR8 and a successful image signature check.
TLS authenticates the enclave through possession of the signed key. This protocol uses a custom verifier for the AnTT check.
See [AWS document validation](https://docs.aws.amazon.com/enclaves/latest/user/verify-root.html) and [PCR definitions](https://docs.aws.amazon.com/enclaves/latest/user/set-up-attestation.html).

## Build the example

Use a trusted x86-64-v3 Linux build host and verifier. Follow the [Rattle bootstrap instructions](../../rattle/README.md#building-from-source) on both.
Pin the checkout, compiler, Python 3, Go 1.26 or later, Bazel, AWS tools and kernel blobs across builds.
Install `nitro-cli` and the [AWS EIF builder](https://github.com/aws/aws-nitro-enclaves-image-format/tree/v0.8.1/eif_build) on the build host.
The builder accepts explicit ramdisks, which lets the packager fix every CPIO entry.

```sh
cargo install --git https://github.com/aws/aws-nitro-enclaves-image-format --tag v0.8.1 eif_build
```

Start at the repository root. The `checked=off` flag [disables imports of prechecked release results](../../rattle/bazel/checked.bzl).
Rattle checks the proofs locally.

```sh
cd rattle
bazel build --define=checked=off \
  --aspects=//bazel:attestation.bzl%attestation \
  --output_groups=rattle_attestation //tests/programs/cat:cat
cd ../tools/nitro
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false \
  -ldflags='-s -w -buildid=' -o ../../rattle/build/nitro/ ./cmd/...
program=../../rattle/bazel-bin/tests/programs/cat/cat
python3 build_eif.py --init "$program" --spec "$program.spec" \
  --proof "$program.proof.cert" --shim ../../rattle/build/nitro/shim \
  --blobs /usr/share/nitro_enclaves/blobs --out ../../rattle/build/release
```

Use a new output directory for each build. The packager sets the build time and archive timestamps to the Unix epoch.
It checks PCR0–2 independently against `nitro-cli describe-eif` before it publishes the directory.
The blobs directory must contain `bzImage`, `cmdline`, `init` and `nsm.ko` from the same x86-64 release.

Keep `release/policy/` in the verifier's trusted store. It contains `measurements.json`, `init.sha384`, `spec` and `proof.cert`.
For a signed EIF, refresh `measurements.json` from the final image with `nitro-cli describe-eif` on the trusted builder.

## Launch and verify

Copy `release/app.eif` and `nitro/relay` to the Nitro-enabled EC2 parent.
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
printf 'hello\n' | rattle/build/nitro/verify -addr 127.0.0.1:5000 \
  -workspace rattle -target //tests/programs/cat:cat -policy rattle/build/release/policy
```

Expect `hello` on standard output. Build logs and errors go to standard error.
Each connection supports one request and response, up to 16 MiB each.
The shim runs `/init` as UID and GID 65534 with a one-minute timeout.
Any client with access to the relay can invoke the application.

## Proof-based authorization

The data owner can approve a property once and use it to decide which builds may receive input.
The example grants `copy-stdin` to the `cat` crate. Each successful invocation sends one request.
The verifier controls data release. It does not control who can connect to the relay.

Review [the theorem](../../rattle/tests/programs/cat/proofs/Guarantee.antt) and [the I/O specification](../../rattle/tests/programs/cat/specs/Lib.antt).
The theorem identifies the generated `main-guarantee` with the reviewed contract.

The program may only read stdin and write stdout. Output follows the input in order, at most 4,096 bytes behind.
A successful exit requires a complete copy. The contract allows I/O failure and does not guarantee termination.
Use public sample data here because `cat` returns its input.

### Approve the example

Run these Bash commands from the repository root on the trusted verifier.
Use the shim and kernel files from the build above. The verifier only needs Python and the Rattle build tools to calculate measurements.

```bash
verify=rattle/build/nitro/verify
common=(-workspace rattle -blobs /usr/share/nitro_enclaves/blobs -shim rattle/build/nitro/shim)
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

Repeat the build above with target `//tests/programs/cat:cat.o3`, program path `../../rattle/bazel-bin/tests/programs/cat/cat.o3` and a fresh output directory.
Launch that EIF and forward the port as before. In the verifier shell, run

```bash
printf 'hello\n' | "$verify" authorize "${candidate[@]}" -action copy-stdin -addr 127.0.0.1:5000
```

`authorize` repeats the build and policy checks independently. It derives PCR0 and PCR2 from the candidate's exact files.
It checks the fresh Nitro quote, matches all three artifacts and authenticates the TLS key. Only then does it read stdin.
The expected response is `hello`. A quote from the original build fails if its measurements differ.

### What the grant trusts

The [authorization aspect](../../rattle/bazel/attestation.bzl) records the checked `Guarantee.antt` and the program's specification inputs.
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
| Proof certificate | 64 MiB |
| ELF | 64 MiB |

TLS 1.3 then starts on the same stream. The request and response use the same length prefix inside TLS.
The relay only copies bytes.

The proof covers the Rattle child under its [machine assumptions](../../rattle/compiler/backend/refinement/README.md).
The trusted base also includes Nitro, the kernel, AWS bootstrap, Go shim, verifier and build tools.
Rattle assumes Linux 6.18 behavior. The [AWS x86-64 kernel configuration](https://github.com/aws/aws-nitro-enclaves-cli/blob/main/blobs/x86_64/bzImage.config) identifies Linux 4.14.256.
Compatibility with that model remains an assumption for each kernel and processor.
Review the [research preview's known holes](../../rattle/docs/THREAT_MODEL.md) before you rely on the verdict.

## Local checks

Run these commands from `tools/nitro`.

```sh
go test -v -run TestProofAuthorization ./cmd/verify
go test -race ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go vet ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./cmd/...
python3 -B -m unittest discover -v
```

The authorization test uses the example's actual AnTT files and simulated measurements. It does not run the prover.
The signature tests use an [AWS-signed debug document](https://github.com/aws-samples/aws-iot-validate-enclave-attestation/blob/main/validate_doc/att_doc_sample.bin) at its historical issue time.
The session tests substitute the NSM boundary and use real TLS. The packaging tests simulate the AWS commands.
A live run requires the compiler, AWS image tools and a Nitro-enabled parent.
