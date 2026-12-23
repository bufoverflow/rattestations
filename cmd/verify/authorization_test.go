package main

import (
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/bufoverflow/rattestations/internal/session"
	"github.com/bufoverflow/rattestations/nitro"
)

const cat = "//tests/programs/cat:cat"

// The policy tests run without downloading the Rattle source tree.
func exampleClaims() map[string]string {
	return map[string]string{
		"tests/programs/cat/specs/Lib.antt":        strings.Repeat("11", 48),
		"tests/programs/cat/proofs/Guarantee.antt": strings.Repeat("22", 48),
		"@trusted-inputs":                          strings.Repeat("33", 48),
	}
}

func exportClaims(t *testing.T, dir, target, dependency string, extra ...string) map[string]string {
	t.Helper()
	output := filepath.Join(t.TempDir(), "claims.json")
	exporter, err := filepath.Abs("../../integrations/rattle/authorization.py")
	if err != nil {
		t.Fatal(err)
	}
	pkg, _, _ := strings.Cut(strings.TrimPrefix(target, "//"), ":")
	args := []string{"-I", exporter, output, pkg + "/specs/Lib.antt", pkg + "/proofs/Guarantee.antt"}
	args = append(args, extra...)
	cmd := exec.Command("python3", append(args, "--trusted", dependency)...)
	cmd.Dir = dir
	if data, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("export claims: %v: %s", err, data)
	}
	claims, err := readClaims(output, target)
	if err != nil {
		t.Fatal(err)
	}
	return claims
}

// Run the exporter on the real AnTT example if the submodule is available.
func TestExportCatClaims(t *testing.T) {
	const dir = "../../third_party/rattle/rattle"
	if _, err := os.Stat(dir + "/MODULE.bazel"); os.IsNotExist(err) {
		t.Skip("run git submodule update --init to test the upstream cat example")
	}
	claims := exportClaims(t, dir, cat, "library/std/specs/System/Io.antt")
	other := exportClaims(t, dir, cat, "library/std/specs/Lemmas/Claims.antt")
	if claims["@trusted-inputs"] == other["@trusted-inputs"] {
		t.Fatal("different dependencies produced identical claims")
	}
	delete(claims, "@trusted-inputs")
	delete(other, "@trusted-inputs")
	if !maps.Equal(claims, other) {
		t.Fatal("dependency change modified the program claims")
	}
}

func exampleGrant(target, action string, claims map[string]string) (grant, nitro.Image) {
	g := grant{
		Version: 1, Action: action, Program: target, Claims: claims,
		PCR1: strings.Repeat("11", 48), Shim: strings.Repeat("aa", 48), PCR8: "any",
	}
	return g, nitro.Image{ShimSHA384: g.Shim, Measurements: map[string]string{
		"PCR0": strings.Repeat("20", 48), "PCR1": g.PCR1, "PCR2": strings.Repeat("22", 48),
	}}
}

func TestExportDelegateClaims(t *testing.T) {
	const target = "//demos/delegate:delegate"
	const policy = "demos/delegate/specs/Policy.antt"
	claims := exportClaims(t, "../../integrations/rattle", target, "attestation.bzl", policy)
	g, image := exampleGrant(target, "check-delegation", claims)
	if _, err := g.authorize(claims, image); err != nil {
		t.Fatal(err)
	}
	altered := maps.Clone(claims)
	delete(altered, policy)
	if _, err := g.authorize(altered, image); err == nil {
		t.Fatal("accepted a build without the approved delegation policy")
	}
}

func TestProofAuthorization(t *testing.T) {
	claims := exampleClaims()
	g, image := exampleGrant(cat, "copy-stdin", claims)
	data, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "grant.json")
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := g.authorize(claims, image); err != nil {
		t.Fatal(err)
	}
	t.Run("same grant accepts a new verified build", func(t *testing.T) {
		target := cat + ".o3"
		approved, err := loadGrant(file, target, "copy-stdin")
		if err != nil {
			t.Fatal(err)
		}
		next := nitro.Image{ShimSHA384: g.Shim, Measurements: map[string]string{
			"PCR0": strings.Repeat("30", 48), "PCR1": g.PCR1, "PCR2": strings.Repeat("32", 48),
		}}
		for _, signer := range []string{"any", strings.Repeat("88", 48)} {
			approved.PCR8 = signer
			got, err := approved.authorize(claims, next)
			if err != nil {
				t.Fatal(err)
			}
			expected := map[string]string{
				"PCR0": strings.Repeat("30", 48), "PCR1": g.PCR1, "PCR2": strings.Repeat("32", 48),
			}
			if signer != "any" {
				expected["PCR8"] = signer
			}
			want, err := session.NewPolicy(expected)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("wrong candidate policy for PCR8 %s: got %#v, want %#v", signer, got, want)
			}
			if _, ok := next.Measurements["PCR8"]; ok {
				t.Fatal("signer policy mutated candidate measurements")
			}
		}
	})
	t.Run("deny changed dependencies", func(t *testing.T) {
		different := maps.Clone(claims)
		different["@trusted-inputs"] = strings.Repeat("44", 48)
		if _, err := g.authorize(different, image); err == nil {
			t.Fatal("accepted different dependencies")
		}
	})
	for _, key := range []string{"tests/programs/cat/specs/Lib.antt", "tests/programs/cat/proofs/Guarantee.antt", "tests/programs/cat/lemmas/extra.antt"} {
		t.Run("deny modified "+key, func(t *testing.T) {
			inputs := maps.Clone(claims)
			inputs[key] = strings.Repeat("bb", 48)
			if _, err := g.authorize(inputs, image); err == nil {
				t.Fatal("accepted different contract")
			}
		})
	}
	for _, name := range []string{"action", "program", "package"} {
		t.Run("deny wrong "+name, func(t *testing.T) {
			target, action := cat, "copy-stdin"
			switch name {
			case "action":
				action = "export-key"
			case "program":
				target = "//tests/programs/cat:other"
			case "package":
				target = "//other:cat"
			}
			if _, err := loadGrant(file, target, action); err == nil {
				t.Fatal("unexpected grant")
			}
		})
	}
	for _, key := range []string{"shim", "PCR1", "PCR8"} {
		t.Run("deny invalid "+key, func(t *testing.T) {
			other := g
			switch key {
			case "shim":
				other.Shim = strings.Repeat("33", 48)
			case "PCR1":
				other.PCR1 = strings.Repeat("44", 48)
			case "PCR8":
				other.PCR8 = ""
			}
			if _, err := other.authorize(claims, image); err == nil {
				t.Fatal("accepted invalid platform")
			}
		})
	}
}

func TestRejectMalformedGrant(t *testing.T) {
	file := filepath.Join(t.TempDir(), "grant.json")
	const valid = `{"program":"//tests/programs/cat:cat","action":"copy-stdin","version":1}`
	for _, data := range []string{
		"", "null", valid + "{}",
		strings.Replace(valid, `"version":1`, `"version":2`, 1),
		strings.Replace(valid, `"version":1`, `"version":1,"allow":true`, 1),
	} {
		if err := os.WriteFile(file, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadGrant(file, cat, "copy-stdin"); err == nil {
			t.Fatalf("accepted malformed grant: %s", data)
		}
	}
}

func TestMissingOrMalformedClaim(t *testing.T) {
	claims := exampleClaims()
	file := filepath.Join(t.TempDir(), "cat.claims.json")
	for name := range claims {
		altered := maps.Clone(claims)
		for _, value := range []string{"", "invalid"} {
			altered[name] = value
			data, err := json.Marshal(altered)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, data, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := readClaims(file, cat); err == nil {
				t.Fatalf("accepted invalid %s", name)
			}
		}
	}
}
