// Package session binds a Rattle verdict to a Nitro-attested TLS connection.
package session

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
)

const (
	maxQuote = 16 << 10
	MaxIO    = 16 << 20
)

// Artifacts come from a local proved build or the measured application ramdisk.
type Artifacts struct {
	Init, Spec, Proof []byte
}

func Load(initPath, specPath, proofPath string) (Artifacts, error) {
	var a Artifacts
	for _, file := range []struct {
		path string
		dst  *[]byte
		max  int64
	}{
		{initPath, &a.Init, 64 << 20},
		{specPath, &a.Spec, 16 << 20},
		{proofPath, &a.Proof, 64 << 20},
	} {
		f, err := os.Open(file.path)
		if err != nil {
			return Artifacts{}, err
		}
		data, err := io.ReadAll(io.LimitReader(f, file.max+1))
		f.Close()
		if err != nil {
			return Artifacts{}, err
		}
		if len(data) == 0 || int64(len(data)) > file.max {
			return Artifacts{}, fmt.Errorf("invalid artifact size for %s", file.path)
		}
		*file.dst = data
	}
	return a, nil
}

// Binding is the exact NSM user_data field. PCR2 also covers the proof.
func (a Artifacts) Binding() []byte {
	elf := sha512.Sum384(a.Init)
	h := sha512.New384()
	h.Write(a.Spec)
	h.Write(elf[:])
	return h.Sum(nil)
}

func writeFrame(w io.Writer, data []byte) error {
	if err := binary.Write(w, binary.BigEndian, uint32(len(data))); err != nil {
		return err
	}
	_, err := w.Write(data)
	return err
}

func readFrame(r io.Reader, limit uint32) ([]byte, error) {
	var size uint32
	if err := binary.Read(r, binary.BigEndian, &size); err != nil {
		return nil, err
	}
	if size > limit {
		return nil, errors.New("frame exceeds size limit")
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(r, data); err != nil {
		return nil, err
	}
	return data, nil
}

func (a Artifacts) writeEvidence(w io.Writer, document []byte) error {
	if len(document) == 0 || len(document) > maxQuote {
		return errors.New("invalid NSM document size")
	}
	for _, field := range [][]byte{document, a.Spec, a.Proof, a.Init} {
		if err := writeFrame(w, field); err != nil {
			return err
		}
	}
	return nil
}

// Never extract or execute a peer-supplied archive.
func (a Artifacts) match(r io.Reader) error {
	for _, field := range []struct {
		name string
		want []byte
	}{
		{"specification", a.Spec},
		{"proof certificate", a.Proof},
		{"executable", a.Init},
	} {
		got, err := readFrame(r, uint32(len(field.want)))
		if err != nil {
			return fmt.Errorf("read %s: %w", field.name, err)
		}
		if len(got) == 0 || !bytes.Equal(got, field.want) {
			return fmt.Errorf("%s differs from the local proved build", field.name)
		}
	}
	return nil
}
