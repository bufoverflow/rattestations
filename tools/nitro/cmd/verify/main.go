// Command verify replays a trusted Rattle target and exchanges one message
// with the corresponding Nitro enclave through an untrusted TCP/vsock relay.
package main

import (
	"bytes"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"rattle/nitro"
	"rattle/nitro/internal/session"
)

var binaryLabel = regexp.MustCompile("^//([a-zA-Z0-9_][a-zA-Z0-9_.-]*/)*[a-zA-Z0-9_][a-zA-Z0-9_.-]*:[a-zA-Z0-9_][a-zA-Z0-9_.-]*$")

type build struct {
	session.Artifacts
	claims map[string]string
}

// Replay before generating the challenge. A cold proof build can take much
// longer than an NSM signing certificate lives. Only local policy selects
// a workspace or label, and each invocation gets a new Bazel output base.
func replay(workspace, target string, requireClaims bool) (build, error) {
	if workspace == "" || !binaryLabel.MatchString(target) {
		return build{}, errors.New("provide -workspace and a -target of the form //package:binary")
	}
	tmp, err := os.MkdirTemp("", "rattle-verify-")
	if err != nil {
		return build{}, err
	}
	defer os.RemoveAll(tmp)
	base, err := filepath.Abs(tmp)
	if err != nil {
		return build{}, err
	}
	aspects := "//bazel:attestation.bzl%attestation"
	groups := "rattle_attestation"
	if requireClaims {
		aspects += ",//bazel:attestation.bzl%authorization"
		groups += ",rattle_authorization"
	}
	cmd := exec.Command("bazel", "--batch", "--nosystem_rc", "--nohome_rc",
		"--output_base="+filepath.Join(base, "out"), "build",
		"--define=checked=off", "--noremote_accept_cached", "--disk_cache=",
		"--symlink_prefix="+filepath.Join(base, "bazel-"),
		"--aspects="+aspects, "--output_groups="+groups, target)
	cmd.Dir = workspace
	cmd.Stderr, cmd.Stdout = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return build{}, fmt.Errorf("Rattle proof build failed: %w", err)
	}
	pkg, name, _ := strings.Cut(strings.TrimPrefix(target, "//"), ":")
	init := filepath.Join(base, "bazel-bin", pkg, name)
	var proved build
	proved.Artifacts, err = session.Load(init, init+".spec", init+".proof.cert")
	if err == nil && requireClaims {
		proved.claims, err = readClaims(init+".claims.json", target)
	}
	return proved, err
}

func checkReferences(dir string, proved session.Artifacts) error {
	expected := map[string][]byte{
		"init.sha384": fmt.Appendf(nil, "%x\n", sha512.Sum384(proved.Init)),
		"spec":        proved.Spec,
		"proof.cert":  proved.Proof,
	}
	for name, want := range expected {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		if !bytes.Equal(got, want) {
			return fmt.Errorf("approved %s differs from the local proved build", name)
		}
	}
	return nil
}

func run() error {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "propose", "check", "authorize":
			return runProofPolicy(os.Args[1], os.Args[2:])
		}
	}
	workspace := flag.String("workspace", "", "trusted Rattle Bazel workspace with a bootstrapped compiler")
	target := flag.String("target", "", "approved //package:binary")
	dir := flag.String("policy", "", "trusted policy directory produced by build_eif.py")
	addr := flag.String("addr", "", "TCP relay host:port")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "verify [propose | check | authorize] [flags]")
		fmt.Fprintln(os.Stderr, "Use a subcommand with -help for proof-based authorization.")
		flag.PrintDefaults()
	}
	flag.Parse()
	if *dir == "" || *addr == "" || flag.NArg() != 0 {
		flag.Usage()
		return errors.New("provide -policy, -workspace, -target and -addr")
	}
	data, err := os.ReadFile(filepath.Join(*dir, "measurements.json"))
	if err != nil {
		return err
	}
	policy, err := session.ParsePolicy(data)
	if err != nil {
		return err
	}
	proved, err := replay(*workspace, *target, false)
	if err != nil {
		return err
	}
	if err := checkReferences(*dir, proved.Artifacts); err != nil {
		return err
	}
	input, err := io.ReadAll(io.LimitReader(os.Stdin, session.MaxIO+1))
	if err != nil {
		return err
	}
	if len(input) > session.MaxIO {
		return errors.New("application input exceeds limit")
	}
	return release(*addr, policy, proved.Artifacts, bytes.NewReader(input))
}

func release(addr string, policy session.Policy, proved session.Artifacts, input io.Reader) error {
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	output, err := session.ExchangeFrom(conn, policy, proved, input)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(output)
	return err
}

func runProofPolicy(mode string, args []string) error {
	flags := flag.NewFlagSet("verify "+mode, flag.ContinueOnError)
	workspace := flags.String("workspace", "", "trusted Rattle Bazel workspace")
	target := flags.String("target", "", "candidate //package:binary")
	action := flags.String("action", "", "requested operation on verifier input")
	blobs := flags.String("blobs", "", "local directory of AWS kernel and bootstrap files")
	shim := flags.String("shim", "", "local static Nitro shim")
	var file, addr, signer string
	if mode == "propose" {
		flags.StringVar(&signer, "pcr8", "any", "required signing certificate PCR8, or any")
	} else {
		flags.StringVar(&file, "proof-policy", "", "trusted grant JSON")
	}
	if mode == "authorize" {
		flags.StringVar(&addr, "addr", "", "TCP relay host:port")
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 || *action == "" || *blobs == "" || *shim == "" ||
		*workspace == "" || !binaryLabel.MatchString(*target) ||
		(mode != "propose" && file == "") || (mode == "authorize" && addr == "") {
		flags.Usage()
		return errors.New("missing or invalid proof authorization arguments")
	}

	var g grant
	var err error
	if mode != "propose" {
		g, err = loadGrant(file, *target, *action)
		if err != nil {
			return err
		}
	}
	proved, err := replay(*workspace, *target, true)
	if err != nil {
		return err
	}
	image, err := nitro.Measure(proved.Artifacts, *blobs, *shim)
	if err != nil {
		return err
	}
	if mode == "propose" {
		g = grant{
			Version: 1,
			Action:  *action,
			Program: program(*target),
			Claims:  proved.claims,
			PCR1:    image.Measurements["PCR1"],
			Shim:    image.ShimSHA384,
			PCR8:    signer,
		}
	}
	policy, err := g.authorize(proved.claims, image)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	switch mode {
	case "propose":
		return encoder.Encode(g)
	case "check":
		// Offline eligibility only. No challenge, application data or key release.
		return encoder.Encode(image)
	case "authorize":
		return release(addr, policy, proved.Artifacts, os.Stdin)
	default:
		return errors.New("unknown authorization mode")
	}
}

func main() {
	log.SetFlags(0)
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
