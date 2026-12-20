// Command relay forwards an opaque TCP stream to a Nitro enclave on the parent EC2 instance.
package main

import (
	"context"
	"flag"
	"io"
	"log"
	"math"
	"net"
	"time"

	"github.com/mdlayher/vsock"
)

func forward(client net.Conn, cid uint32) error {
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	enclave, err := vsock.DialContext(ctx, cid, 5000, nil)
	if err != nil {
		return err
	}
	defer enclave.Close()
	deadline := time.Now().Add(2 * time.Minute)
	if err := client.SetDeadline(deadline); err != nil {
		return err
	}
	if err := enclave.SetDeadline(deadline); err != nil {
		return err
	}
	go func() {
		io.Copy(enclave, client)
		enclave.CloseWrite()
	}()
	_, err = io.Copy(client, enclave)
	return err
}

func main() {
	listen := flag.String("listen", "127.0.0.1:5000", "TCP listen address")
	cid := flag.Uint64("cid", 0, "enclave CID from nitro-cli run-enclave")
	flag.Parse()
	if *cid < 4 || *cid >= math.MaxUint32 || flag.NArg() != 0 {
		log.Fatal("provide an enclave -cid")
	}
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	for {
		client, err := listener.Accept()
		if err != nil {
			log.Fatal(err)
		}
		if err := forward(client, uint32(*cid)); err != nil {
			log.Print(err)
		}
	}
}
