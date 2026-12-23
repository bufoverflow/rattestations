package rattle

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Exercise replay from a workspace that has no demo package of its own.
// A stand-in for Bazel checks the files on the supplied package path.
func TestReplayDelegate(t *testing.T) {
	bin := t.TempDir()
	const probe = `#!/bin/sh
set -eu
for arg do
    case "$arg" in
        --package_path=%workspace%:*) root=${arg#*:} ;;
        --inject_repository=rattestations=*) repo=${arg#--inject_repository=rattestations=} ;;
    esac
done
test "$root" = "$repo"
cd "$root/demos/delegate"
for file in BUILD.bazel src/main.rt specs/Lib.antt proofs/Lib.antt proofs/Guarantee.antt; do
    test -s "$file"
done
`
	if err := os.WriteFile(filepath.Join(bin, "bazel"), []byte(probe), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	if err := Build(t.TempDir(), "//demos/delegate:delegate", t.TempDir(), true); err != nil {
		t.Fatal(err)
	}
}

// Construct a local gitlink. No compiler, GitHub connection or submodule
// download is required to exercise the revision and cleanliness checks.
func TestPinnedWorkspace(t *testing.T) {
	t.Chdir(t.TempDir())
	git := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir,
			"-c", "user.name=Test", "-c", "user.email=test@example.invalid",
			"-c", "commit.gpgSign=false", "-c", "core.hooksPath=/dev/null"}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git(".", "init", "-q")
	if _, err := PinnedWorkspace(); err == nil {
		t.Fatal("accepted a missing gitlink")
	}
	workspace := filepath.Join(submodule, "rattle")
	if err := os.MkdirAll(workspace, 0755); err != nil {
		t.Fatal(err)
	}
	git(submodule, "init", "-q")
	git(submodule, "commit", "-qm", "initial", "--allow-empty")
	rev := git(submodule, "rev-parse", "HEAD")
	git(".", "update-index", "--add", "--cacheinfo", "160000,"+rev+","+submodule)
	git(".", "commit", "-qm", "pin")
	if got, err := PinnedWorkspace(); err != nil || got != workspace {
		t.Fatalf("workspace = %q, error = %v", got, err)
	}
	if err := os.WriteFile(filepath.Join(workspace, "BUILD.bazel"), []byte("# changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := PinnedWorkspace(); err == nil {
		t.Fatal("accepted a modified dependency")
	}
	git(submodule, "add", "rattle/BUILD.bazel")
	git(submodule, "commit", "-qm", "new version")
	if _, err := PinnedWorkspace(); err == nil {
		t.Fatal("accepted a clean checkout at another revision")
	}
}
