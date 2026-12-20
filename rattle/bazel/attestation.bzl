# SPDX-License-Identifier: Apache-2.0

"""Export a proved program, its contract sources and its replayable AnTT inputs."""

load(":proofs.bzl", "logic_for", "read_by_contracts")

def _require_verdict(ctx):
    if ctx.rule.kind != "_binary" or not ctx.rule.attr.proved:
        fail("attestation requires a proved Rattle binary without foreign code")
    if ctx.rule.attr.axioms or ctx.rule.attr.unproved:
        fail("attestation excludes extra axioms and unproved modules")

def _attestation_impl(target, ctx):
    _require_verdict(ctx)
    # Only the whole-program verdict publishes this executable. Serialized
    # checker caches are local to the build and must never come from the peer.
    executable = target[DefaultInfo].files_to_run.executable
    spec = ctx.actions.declare_file(ctx.label.name + ".spec")
    proof = ctx.actions.declare_file(ctx.label.name + ".proof.cert")
    sources = depset(ctx.rule.files.srcs + read_by_contracts(ctx.rule) + [ctx.rule.file.root]).to_list()
    proofs = ctx.rule.files.proofs
    args = ctx.actions.args()
    args.add(ctx.file._archive)
    args.add(executable)
    args.add(spec)
    args.add(proof)
    args.add("//%s:%s" % (ctx.label.package, ctx.label.name))
    args.add("--spec")
    args.add_all(sorted([f.path for f in sources]))
    args.add("--proofs")
    args.add_all(sorted([f.path for f in proofs]))
    ctx.actions.run_shell(
        inputs = [ctx.file._archive, executable] + sources + proofs,
        outputs = [spec, proof],
        arguments = [args],
        mnemonic = "RattleAttestation",
        command = 'exec python3 "$@"',
    )
    return [OutputGroupInfo(rattle_attestation = depset([executable, spec, proof]))]

attestation = aspect(
    implementation = _attestation_impl,
    attrs = {"_archive": attr.label(default = "//bazel:attestation.py", allow_single_file = True)},
)

_Dependencies = provider(fields = ["files"])

def _authorization_impl(target, ctx):
    # Follow only the Rattle crate graph. Pin the definitions on which the
    # approved claim depends even if its own text stays the same.
    below = [dep[_Dependencies].files for dep in ctx.rule.attr.deps]
    logic = logic_for(ctx.rule, "theorem").hashes
    if ctx.rule.kind == "_library":
        files = ctx.rule.files.srcs + ctx.rule.files.specs + ctx.rule.files.proofs
        return [_Dependencies(files = depset(files + [logic], transitive = below))]

    _require_verdict(ctx)
    prefix = ctx.label.package + "/"
    proofs = {file.path: file for file in ctx.rule.files.proofs}
    specs = read_by_contracts(ctx.rule)
    guarantee = proofs.get(prefix + "proofs/Guarantee.antt")
    if not guarantee or prefix + "proofs/Lib.antt" not in proofs:
        fail("authorization requires proofs/Lib.antt and proofs/Guarantee.antt")
    if prefix + "specs/Lib.antt" not in [file.path for file in specs]:
        fail("authorization requires specs/Lib.antt")

    # The verifier consumes these pins only after the same build has proved
    # and published the candidate. They are never taken from peer evidence.
    executable = target[DefaultInfo].files_to_run.executable
    trusted = depset([
        ctx.rule.executable._rattle,
        logic,
        logic_for(ctx.rule, "verdict").hashes,
    ], transitive = below).to_list()
    claims = specs + [guarantee]
    output = ctx.actions.declare_file(ctx.label.name + ".claims.json")
    args = ctx.actions.args()
    args.add(ctx.file._claims)
    args.add(output)
    args.add_all(claims)
    args.add("--trusted")
    args.add_all(trusted)
    ctx.actions.run_shell(
        inputs = [ctx.file._claims, executable] + claims + trusted,
        outputs = [output],
        arguments = [args],
        mnemonic = "RattleAuthorization",
        command = 'exec python3 "$@"',
    )
    return [OutputGroupInfo(rattle_authorization = depset([output]))]

authorization = aspect(
    implementation = _authorization_impl,
    attr_aspects = ["deps"],
    attrs = {"_claims": attr.label(default = "//bazel:authorization.py", allow_single_file = True)},
)
