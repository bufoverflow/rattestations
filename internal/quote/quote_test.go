package quote

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// AWS's MIT-0 sample is a real signed debug-mode document with null optional
// fields. It exercises authentication only. A release policy must reject it.
// https://github.com/aws-samples/aws-iot-validate-enclave-attestation/blob/main/validate_doc/att_doc_sample.bin
// Git blob e8dc09f2e502965d26689c110c3e699163334ebc
func sample(t *testing.T) ([]byte, time.Time) {
	t.Helper()
	doc, err := os.ReadFile("testdata/att_doc_sample.cbor")
	if err != nil {
		t.Fatal(err)
	}
	return doc, time.UnixMilli(1680004560937)
}

func TestAWSAttestation(t *testing.T) {
	doc, issued := sample(t)
	for _, data := range [][]byte{doc, append([]byte{0xd2}, doc...)} {
		claims, err := Verify(data, issued.Add(time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if !claims.Timestamp.Equal(issued) || len(claims.PCRs) != 16 || !bytes.Equal(claims.PCRs[0], make([]byte, 48)) {
			t.Fatalf("unexpected Nitro claims: %+v", claims)
		}
	}
}

func TestRejectInvalidAttestation(t *testing.T) {
	doc, issued := sample(t)
	var envelope sign1
	if err := cbor.Unmarshal(doc, &envelope); err != nil {
		t.Fatal(err)
	}
	var claims payload
	if err := cbor.Unmarshal(envelope.Payload.Bytes(), &claims); err != nil {
		t.Fatal(err)
	}
	replace := func(field cbor.ByteString) []byte {
		t.Helper()
		data := bytes.Clone(doc)
		start := bytes.Index(data, field.Bytes())
		if start < 0 || len(field) == 0 {
			t.Fatal("missing sample field")
		}
		data[start+len(field)-1] ^= 1
		return data
	}
	alter := func(edited sign1) []byte {
		t.Helper()
		data, err := cbor.Marshal(edited)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	unsignedHeader := envelope
	unsignedHeader.Unprotected = map[int]any{1: -35}
	duplicate := envelope
	duplicate.Payload = "\xa2\x65nonce\x41a\x65nonce\x41b"
	for _, tc := range []struct {
		name string
		data []byte
		now  time.Time
		want string
	}{
		{"expired", doc, issued.Add(24 * time.Hour), "certificate chain"},
		{"untrusted root", replace(claims.CABundle[0]), issued, "untrusted"},
		{"broken intermediate", replace(claims.CABundle[1]), issued, "certificate chain"},
		{"broken leaf", replace(claims.Certificate), issued, "certificate chain"},
		{"modified PCR", replace(claims.PCRs[uint64(0)]), issued, "signature"},
		{"bad signature", replace(envelope.Signature), issued, "signature"},
		{"wrong algorithm", replace(envelope.Protected), issued, "headers"},
		{"unprotected algorithm", alter(unsignedHeader), issued, "headers"},
		{"duplicate nonce", alter(duplicate), issued, "duplicate map key"},
		{"wrong tag", append([]byte{0xd3}, doc...), issued, "COSE_Sign1"},
		{"nested tag", append([]byte{0xd2, 0xd2}, doc...), issued, "COSE_Sign1"},
		{"trailing CBOR", append(bytes.Clone(doc), 0), issued, "COSE_Sign1"},
		{"truncated", doc[:len(doc)-1], issued, "COSE_Sign1"},
		{"empty", nil, issued, "size"},
		{"oversized", make([]byte, 16385), issued, "size"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Verify(tc.data, tc.now)
			if got != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, %v, want error containing %q", got, err, tc.want)
			}
		})
	}
}
