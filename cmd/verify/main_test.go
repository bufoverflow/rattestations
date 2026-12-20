package main

import (
	"crypto/sha512"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/bufoverflow/rattestations/internal/session"
)

func TestApprovedBuild(t *testing.T) {
	dir := t.TempDir()
	a := session.Artifacts{Init: []byte("init"), Spec: []byte("spec"), Proof: []byte("proof")}
	files := map[string][]byte{
		"init.sha384": []byte(fmt.Sprintf("%x\n", sha512.Sum384(a.Init))),
		"spec":        a.Spec,
		"proof.cert":  a.Proof,
	}
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for name, data := range files {
		write(name, data)
	}
	if err := checkReferences(dir, a); err != nil {
		t.Fatal(err)
	}
	for name, data := range files {
		write(name, []byte("changed"))
		if err := checkReferences(dir, a); err == nil {
			t.Errorf("accepted different %s", name)
		}
		write(name, data)
	}
}

func TestReplayLabels(t *testing.T) {
	for _, label := range []string{"--unproved", "//../other:app", "//pkg:../app", "//...:all", "@repo//:bin"} {
		if binaryLabel.MatchString(label) {
			t.Errorf("accepted %q", label)
		}
	}
	if !binaryLabel.MatchString("//tests/programs/cat:cat.o3") {
		t.Fatal("rejected proved example target")
	}
}
