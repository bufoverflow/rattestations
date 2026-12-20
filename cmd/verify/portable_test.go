package main

import (
	"bytes"
	"crypto/sha512"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bufoverflow/rattestations/nitro"
)

// This fixture runs only from the test's pinned checkout. The bundle contains
// data only, including a few fixed inputs that simulate checker failures.
const portableChecker = `
import hashlib, json, sys
from pathlib import Path

assert sys.flags.isolated and sys.argv[1] == "check"
args = dict(zip(sys.argv[2::2], sys.argv[3::2]))
assert args["--claim"] == "cat"
binary = Path(args["--binary"]).read_bytes()
cert = Path(args["--certificate"]).read_bytes()
spec = b"reviewed claim"
def digest(data):
    return hashlib.sha384(data).hexdigest()
ref = dict(format="rattle-cert-ref-v1", backend="rattle-mini-x86_64-linux-v1",
           target="//tests/programs/cat:cat", init_sha384=digest(binary),
           spec_sha384=digest(spec), certificate_sha384=digest(cert))
for key in ref:
    if cert == key.encode():
        ref[key] = "invalid"
out = Path(args["--out"])
out.mkdir()
(out / "init").write_bytes(binary)
(out / "spec").write_bytes(spec)
(out / "proof.ref").write_text(json.dumps(ref))
if cert == b"fail after writing":
    sys.exit(1)
`

func writePortableFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func pinTestChecker(t *testing.T) string {
	t.Helper()
	t.Chdir(t.TempDir())
	// Git hooks can pass the caller's repository and index through the environment.
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "GIT_") {
			t.Setenv(key, "") // restore the original value at cleanup
			if err := os.Unsetenv(key); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	git := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "core.hooksPath=/dev/null",
			"-c", "user.name=Test", "-c", "user.email=test@example.invalid"}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	const sub = "third_party/rattle"
	writePortableFile(t, sub+"/rattle/certificates/rattle-cert", portableChecker)
	for _, tool := range []string{"antt", "antt-core"} {
		writePortableFile(t, sub+"/antt/target/release/"+tool, tool)
	}
	git(".", "init", "-q")
	git(sub, "init", "-q")
	git(sub, "add", "-f", ".")
	git(sub, "commit", "-qm", "test checker")
	rev := git(sub, "rev-parse", "HEAD")
	git(".", "update-index", "--add", "--cacheinfo", "160000,"+rev+","+sub)
	git(".", "commit", "-qm", "pin test checker")
	return rev
}

func TestPortableGrant(t *testing.T) {
	rev := pinTestChecker(t)
	const bundle = "incoming bundle"
	writePortableFile(t, bundle+"/init", "first binary")
	writePortableFile(t, bundle+"/proof.cert", "first proof")
	writePortableFile(t, bundle+"/spec", "untrusted spec")
	writePortableFile(t, bundle+"/proof.ref", "untrusted reference")
	first, err := candidate("", cat, bundle, true)
	if err != nil {
		t.Fatal(err)
	}
	digest := func(s string) string { return fmt.Sprintf("%x", sha512.Sum384([]byte(s))) }
	want := map[string]string{
		"@portable-claim": digest("reviewed claim"), "@rattle-revision": digest(rev + "\n"),
		"@antt": digest("antt"), "@antt-core": digest("antt-core"),
	}
	if !maps.Equal(first.claims, want) || string(first.Spec) != "reviewed claim" ||
		!bytes.Contains(first.Proof, []byte(digest("first proof"))) {
		t.Fatalf("unexpected checked artifacts or grant inputs: %+v", first)
	}
	writePortableFile(t, bundle+"/init", "second binary")
	writePortableFile(t, bundle+"/proof.cert", "second proof")
	next, err := candidate("", cat, bundle, true)
	if err != nil {
		t.Fatal(err)
	}
	if string(next.Init) != "second binary" || bytes.Equal(first.Proof, next.Proof) {
		t.Fatal("did not receive the new checked binary and proof reference")
	}
	g := grant{Version: 1, Action: "copy-stdin", Program: cat, Claims: first.claims,
		PCR1: strings.Repeat("11", 48), Shim: strings.Repeat("aa", 48), PCR8: "any"}
	image := nitro.Image{ShimSHA384: g.Shim, Measurements: map[string]string{
		"PCR0": strings.Repeat("20", 48), "PCR1": g.PCR1, "PCR2": strings.Repeat("22", 48),
	}}
	if _, err := g.authorize(next.claims, image); err != nil {
		t.Fatalf("same claim with new proof and binary: %v", err)
	}
	if _, err := g.authorize(exampleClaims(), image); err == nil {
		t.Fatal("portable grant accepted replay claims")
	}
	g.Claims = exampleClaims()
	if _, err := g.authorize(next.claims, image); err == nil {
		t.Fatal("replay grant accepted portable claims")
	}
}

func TestPortableRejections(t *testing.T) {
	pinTestChecker(t)
	const bundle = "bundle"
	writePortableFile(t, bundle+"/init", "binary")
	writePortableFile(t, bundle+"/proof.cert", "proof")
	for _, tc := range []struct{ workspace, target, want string }{
		{"third_party/rattle/rattle", cat, "-workspace"},
		{"", "cat", "-target"},
		{"", cat + ".o3", "base target"},
		{"", "//other:cat", "proof reference differs"},
	} {
		if _, err := candidate(tc.workspace, tc.target, bundle, false); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("workspace %q target %q: got %v, want %q", tc.workspace, tc.target, err, tc.want)
		}
	}
	for _, key := range []string{"format", "backend", "target", "init_sha384", "spec_sha384", "certificate_sha384"} {
		writePortableFile(t, bundle+"/proof.cert", key)
		if _, err := checkBundle("third_party/rattle/rattle", cat, bundle); err == nil || !strings.Contains(err.Error(), "proof reference differs") {
			t.Errorf("invalid %s in proof reference: %v", key, err)
		}
	}
	writePortableFile(t, bundle+"/proof.cert", "fail after writing")
	if _, err := candidate("", cat, bundle, true); err == nil || !strings.Contains(err.Error(), "certificate check failed") {
		t.Fatalf("checker failed after producing output: %v", err)
	}
}

func TestPortableCheckerRejectsMalformedCertificate(t *testing.T) {
	const workspace = "../../third_party/rattle/rattle"
	if _, err := os.Stat(workspace + "/certificates/rattle-cert"); os.IsNotExist(err) {
		t.Skip("initialize the Rattle submodule to test its certificate checker")
	}
	// Pass the ELF header check and fail during decoding, before Linux recheck.
	header := make([]byte, 64)
	copy(header, "\x7fELF\x02\x01\x01")
	header[18] = 0x3e
	bundle := t.TempDir()
	writePortableFile(t, filepath.Join(bundle, "init"), string(header))
	writePortableFile(t, filepath.Join(bundle, "proof.cert"), "malformed certificate")
	_, err := checkBundle(workspace, cat, bundle)
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 2 {
		t.Fatalf("expected certificate checker rejection, got %v", err)
	}
}
