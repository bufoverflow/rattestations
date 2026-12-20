// Command shim is the measured Linux side of the Nitro proof protocol.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/hf/nsm"
	"github.com/hf/nsm/request"
	"github.com/mdlayher/vsock"

	"github.com/bufoverflow/rattestations/internal/session"
)

func attest(nonce, publicKey, userData []byte) ([]byte, error) {
	device, err := nsm.OpenDefaultSession()
	if err != nil {
		return nil, err
	}
	defer device.Close()
	resp, err := device.Send(&request.Attestation{
		Nonce:     nonce,
		PublicKey: publicKey,
		UserData:  userData,
	})
	if err != nil {
		return nil, err
	}
	if resp.Error != "" || resp.Attestation == nil {
		return nil, fmt.Errorf("NSM failed to attest: %s", resp.Error)
	}
	return resp.Attestation.Document, nil
}

func run(input []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/init")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: 65534, Gid: 65534},
	}
	cmd.Stdin = bytes.NewReader(input)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	output, err := io.ReadAll(io.LimitReader(stdout, session.MaxIO+1))
	if err != nil || len(output) > session.MaxIO {
		cancel()
		cmd.Wait()
		return nil, errors.New("application output failed or exceeded limit")
	}
	if err := cmd.Wait(); err != nil {
		return nil, err
	}
	return output, nil
}

func main() {
	// Only the root shim can request documents. The child gets stdio pipes,
	// no NSM descriptor, and no inherited TLS or vsock handles.
	if err := os.Chmod("/dev/nsm", 0600); err != nil {
		log.Fatal(err)
	}
	a, err := session.Load("/init", "/spec", "/proof.cert")
	if err != nil {
		log.Fatal(err)
	}
	listener, err := vsock.Listen(5000, nil)
	if err != nil {
		log.Fatal(err)
	}
	// Bound RAM use to one application invocation at a time.
	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Fatal(err)
		}
		err = session.Serve(conn, a, attest, run)
		conn.Close()
		if err != nil {
			log.Print(err)
		}
	}
}
