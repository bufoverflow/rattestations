// Package rattle adds proof export to an unmodified Rattle Bazel workspace.
package rattle

import (
	"embed"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// The integration and local demo belong to the verifier. Do not load them
// from a candidate. Bazel resolves the demo in the same package path as make.
//
//go:embed BUILD.bazel MODULE.bazel attestation.bzl attestation.py authorization.py
//go:embed demos/delegate/BUILD.bazel demos/delegate/src demos/delegate/specs demos/delegate/proofs
var integration embed.FS

const submodule = "third_party/rattle"

// PinnedWorkspace resolves the gitlink in the Rattestations checkout.
// A caller with a separately managed trusted workspace can supply it explicitly.
func PinnedWorkspace() (string, error) {
	expected, err := exec.Command("git", "rev-parse", "--verify", "HEAD:"+submodule).Output()
	if err != nil {
		return "", fmt.Errorf("run from the Rattestations checkout or provide -workspace")
	}
	workspace := filepath.Join(submodule, "rattle")
	actual, err := exec.Command("git", "-C", workspace, "rev-parse", "HEAD").Output()
	if err != nil || string(actual) != string(expected) {
		return "", fmt.Errorf("need Rattle %s: run git submodule update --init -- %s", strings.TrimSpace(string(expected)), submodule)
	}
	dirty, err := exec.Command("git", "-C", submodule, "status", "--porcelain", "--untracked-files=normal").Output()
	if err != nil || len(dirty) != 0 {
		return "", fmt.Errorf("Rattle submodule must be clean (use -workspace for a separately trusted checkout)")
	}
	return workspace, nil
}

// Build uses a fresh Bazel output base and places the convenience symlinks
// under scratch, alongside a private copy of the embedded Bazel repository.
func Build(workspace, target, scratch string, requireClaims bool) error {
	if workspace == "" {
		var err error
		workspace, err = PinnedWorkspace()
		if err != nil {
			return err
		}
	}
	repo := filepath.Join(scratch, "integration")
	if err := os.CopyFS(repo, integration); err != nil {
		return fmt.Errorf("prepare Rattle integration: %w", err)
	}
	const aspect = "@rattestations//:attestation.bzl%"
	aspects := aspect + "attestation"
	groups := "rattle_attestation"
	if requireClaims {
		aspects += "," + aspect + "authorization"
		groups += ",rattle_authorization"
	}
	cmd := exec.Command("bazel", "--batch", "--nosystem_rc", "--nohome_rc",
		"--output_base="+filepath.Join(scratch, "out"), "build",
		"--define=checked=off", "--noremote_accept_cached", "--disk_cache=",
		"--symlink_prefix="+filepath.Join(scratch, "bazel-"),
		"--package_path=%workspace%:"+repo,
		"--inject_repository=rattestations="+repo,
		"--aspects="+aspects, "--output_groups="+groups, target)
	cmd.Dir = workspace
	cmd.Stderr, cmd.Stdout = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("Rattle proof build failed: %w", err)
	}
	return nil
}
