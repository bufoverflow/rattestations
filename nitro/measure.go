// Package nitro reconstructs the measurements of a locally proved candidate.
package nitro

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/bufoverflow/rattestations/internal/session"
)

// Embed the verifier's packager so the EIF builder and verifier use one CPIO
// layout. A candidate workspace cannot select the measurement implementation.
//
//go:embed build_eif.py
var packager string

type Image struct {
	Measurements map[string]string
	ShimSHA384   string
}

// Measure uses the same in-memory artifacts that the verifier will compare
// against the peer. The only external inputs are the local platform files.
func Measure(proved session.Artifacts, blobs, shim string) (Image, error) {
	dir, err := os.MkdirTemp("", "rattle-measure-")
	if err != nil {
		return Image{}, err
	}
	defer os.RemoveAll(dir)

	args := []string{"-I", "-c", packager, "--measure-only", "--blobs", blobs, "--shim", shim}
	for name, data := range map[string][]byte{"init": proved.Init, "spec": proved.Spec, "proof": proved.Proof} {
		file := filepath.Join(dir, name)
		if err := os.WriteFile(file, data, 0600); err != nil {
			return Image{}, err
		}
		args = append(args, "--"+name, file)
	}
	cmd := exec.Command("python3", args...)
	cmd.Stderr = os.Stderr
	raw, err := cmd.Output()
	if err != nil {
		return Image{}, fmt.Errorf("measure proved build: %w", err)
	}
	var image Image
	if err := json.Unmarshal(raw, &image); err != nil {
		return Image{}, err
	}
	return image, nil
}
