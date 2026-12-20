package main

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"strings"

	"github.com/bufoverflow/rattestations/internal/session"
	"github.com/bufoverflow/rattestations/nitro"
)

// A grant identifies an operation and an AnTT equality about main-guarantee.
// The issuer reviews that equality and its specification before installing
// the grant. The local verifier controls the compiler, libraries and Bazel rules.
type grant struct {
	Version int               `json:"version"`
	Action  string            `json:"action"`
	Program string            `json:"program"`
	Claims  map[string]string `json:"claims_sha384"`
	PCR1    string            `json:"pcr1"`
	Shim    string            `json:"shim_sha384"`
	PCR8    string            `json:"pcr8"`
}

// Rattle uses the part of the target name before the first dot as the crate
// name for baseline and optimized builds. Keep the package path intact.
func program(target string) string {
	pkg, name, _ := strings.Cut(target, ":")
	crate, _, _ := strings.Cut(name, ".")
	return pkg + ":" + crate
}

func loadGrant(file, target, action string) (grant, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return grant{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var g grant
	if err := decoder.Decode(&g); err != nil {
		return grant{}, err
	}
	if decoder.Decode(new(any)) != io.EOF || g.Version != 1 {
		return grant{}, errors.New("invalid proof policy or unsupported version")
	}
	if action == "" || action != g.Action || program(target) != g.Program {
		return grant{}, errors.New("proof policy denies this action or program")
	}
	return g, nil
}

// Only Bazel's local authorization aspect produces this file. Its inputs
// include the published executable, the checked claim and its definitions.
func readClaims(file, target string) (map[string]string, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var claims map[string]string
	if err := json.Unmarshal(data, &claims); err != nil {
		return nil, err
	}
	pkg, _, _ := strings.Cut(strings.TrimPrefix(target, "//"), ":")
	for _, name := range []string{"@trusted-inputs", pkg + "/proofs/Guarantee.antt", pkg + "/specs/Lib.antt"} {
		if claims[name] == "" {
			return nil, fmt.Errorf("missing required claim input %s", name)
		}
	}
	for name, digest := range claims {
		raw, err := hex.DecodeString(digest)
		if err != nil || len(raw) != sha512.Size384 {
			return nil, fmt.Errorf("invalid claim digest for %s", name)
		}
	}
	return claims, nil
}

// Bind the stable grant to exactly one candidate. PCR0 and PCR2 change with
// every different payload. Derive both from the proved artifacts, never from
// an image report supplied by the enclave or its parent.
func (g grant) authorize(claims map[string]string, image nitro.Image) (session.Policy, error) {
	if !maps.Equal(g.Claims, claims) {
		return session.Policy{}, errors.New("proof policy denies the specification, main guarantee or trusted inputs")
	}
	if g.Shim == "" || g.Shim != image.ShimSHA384 || g.PCR1 != image.Measurements["PCR1"] {
		return session.Policy{}, errors.New("proof policy denies the bootstrap or shim")
	}
	values := maps.Clone(image.Measurements)
	if g.PCR8 != "any" {
		values["PCR8"] = g.PCR8
	}
	return session.NewPolicy(values)
}
