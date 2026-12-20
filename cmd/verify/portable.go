package main

import (
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/bufoverflow/rattestations/internal/session"
)

// A bundle supplies only data. Its scripts, spec and proof.ref never decide
// what to check. The trusted checkout supplies the checker and expected claim.
func checkBundle(workspace, target, bundle string) (build, error) {
	_, claim, _ := strings.Cut(target, ":")
	if strings.Contains(claim, ".") {
		return build{}, errors.New("portable claims require a base target and the recheck backend")
	}
	dir, err := os.MkdirTemp("", "rattestations-checked-")
	if err != nil {
		return build{}, err
	}
	defer os.RemoveAll(dir)
	out := filepath.Join(dir, "verified")
	checker := filepath.Join(workspace, "certificates", "rattle-cert")
	cmd := exec.Command("python3", "-I", "-B", checker, "check", "--claim", claim,
		"--certificate", filepath.Join(bundle, "proof.cert"), "--binary", filepath.Join(bundle, "init"),
		"--out", out)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return build{}, fmt.Errorf("portable certificate check failed: %w", err)
	}
	// Use the exact bytes published by the successful checker. The original
	// candidate paths may have changed during the check.
	a, err := session.Load(filepath.Join(out, "init"), filepath.Join(out, "spec"), filepath.Join(out, "proof.ref"))
	if err != nil {
		return build{}, err
	}
	var ref struct {
		Format      string `json:"format"`
		Backend     string `json:"backend"`
		Target      string `json:"target"`
		Init        string `json:"init_sha384"`
		Spec        string `json:"spec_sha384"`
		Certificate string `json:"certificate_sha384"`
	}
	if err := json.Unmarshal(a.Proof, &ref); err != nil {
		return build{}, err
	}
	digest, err := hex.DecodeString(ref.Certificate)
	if err != nil || len(digest) != sha512.Size384 || ref.Format != "rattle-cert-ref-v1" ||
		ref.Backend != "rattle-mini-x86_64-linux-v1" || ref.Target != target ||
		ref.Init != fmt.Sprintf("%x", sha512.Sum384(a.Init)) || ref.Spec != fmt.Sprintf("%x", sha512.Sum384(a.Spec)) {
		return build{}, errors.New("portable proof reference differs from the approved target or checked artifacts")
	}
	// Keep the approved property independent of any one proof or executable.
	// The gitlink covers claim sources, checker code, logic and machine model.
	rev, err := exec.Command("git", "-C", workspace, "rev-parse", "HEAD").Output()
	if err != nil {
		return build{}, err
	}
	claims := map[string]string{
		"@portable-claim":  ref.Spec,
		"@rattle-revision": fmt.Sprintf("%x", sha512.Sum384(rev)),
	}
	for _, tool := range []string{"antt", "antt-core"} {
		f, err := os.Open(filepath.Join(workspace, "..", "antt", "target", "release", tool))
		if err != nil {
			return build{}, err
		}
		hash := sha512.New384()
		_, err = io.Copy(hash, f)
		f.Close()
		if err != nil {
			return build{}, err
		}
		claims["@"+tool] = hex.EncodeToString(hash.Sum(nil))
	}
	return build{Artifacts: a, claims: claims}, nil
}
