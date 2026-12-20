package session

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/bufoverflow/rattestations/internal/quote"
)

func testBuild() Artifacts {
	return Artifacts{Init: []byte("ELF"), Spec: []byte("Φ"), Proof: []byte("AnTT")}
}

func measurements(t *testing.T, edits map[string]string) []byte {
	t.Helper()
	values := map[string]string{
		"HashAlgorithm": "Sha384 { ... }",
		"PCR0":          strings.Repeat("11", 48),
		"PCR1":          strings.Repeat("22", 48),
		"PCR2":          strings.Repeat("33", 48),
	}
	for key, value := range edits {
		values[key] = value
	}
	raw, err := json.Marshal(map[string]any{"Measurements": values})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestPolicy(t *testing.T) {
	if _, err := ParsePolicy(measurements(t, nil)); err != nil {
		t.Fatal(err)
	}
	signed := func(fields string) []byte {
		return append([]byte("{"+fields+","), measurements(t, nil)[1:]...)
	}
	for _, bad := range [][]byte{
		signed(`"IsSigned":true,"SignatureCheck":true`),
		signed(`"IsSigned":true`),
		signed(`"SignatureCheck":false`),
		signed(`"CheckCRC":false`),
		[]byte("{}"), []byte(`{"Measurements":{"PCR0":"ab"}}`),
		measurements(t, map[string]string{"PCR0": ""}),
		measurements(t, map[string]string{"PCR1": strings.Repeat("0", 96)}),
		measurements(t, map[string]string{"PCR2": strings.Repeat("xy", 48)}),
		measurements(t, map[string]string{"PCR8": ""}),
	} {
		if _, err := ParsePolicy(bad); err == nil {
			t.Errorf("accepted policy %s", bad)
		}
	}
}

func TestBinding(t *testing.T) {
	a := testBuild()
	elf := sha512.Sum384(a.Init)
	expected := sha512.Sum384(append([]byte("Φ"), elf[:]...))
	if !bytes.Equal(a.Binding(), expected[:]) {
		t.Fatal("incorrect binary SHA-384 commitment")
	}
}

type inputSpy struct {
	source io.Reader
	read   bool
}

func (s *inputSpy) Read(p []byte) (int, error) {
	s.read = true
	return s.source.Read(p)
}

func TestExchangeRejectsLargeBufferBeforeChallenge(t *testing.T) {
	if _, err := Exchange(nil, Policy{}, Artifacts{}, make([]byte, MaxIO+1)); err == nil {
		t.Fatal("accepted oversized input")
	}
}

func TestExchange(t *testing.T) {
	policy, err := ParsePolicy(measurements(t, map[string]string{"PCR8": strings.Repeat("44", 48)}))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*quote.Claims)
		reject string
	}{
		{"valid", nil, ""},
		{"nonce", func(c *quote.Claims) { c.Nonce[0] ^= 1 }, "challenge"},
		{"stale", func(c *quote.Claims) { c.Timestamp = c.Timestamp.Add(-2 * time.Minute) }, "stale"},
		{"future", func(c *quote.Claims) { c.Timestamp = c.Timestamp.Add(time.Minute) }, "future"},
		{"image", func(c *quote.Claims) { c.PCRs[0][0] ^= 1 }, "PCR0"},
		{"kernel", func(c *quote.Claims) { delete(c.PCRs, 1) }, "PCR1"},
		{"app", func(c *quote.Claims) { c.PCRs[2] = make([]byte, 48) }, "PCR2"},
		{"signer", func(c *quote.Claims) { delete(c.PCRs, 8) }, "PCR8"},
		{"binding", func(c *quote.Claims) { c.UserData[0] ^= 1 }, "user_data"},
		{"key missing", func(c *quote.Claims) { c.PublicKey = nil }, "Ed25519"},
		{"key zero", func(c *quote.Claims) { clear(c.PublicKey) }, "Ed25519"},
		{"key substitution", func(c *quote.Claims) { c.PublicKey[0] ^= 1 }, "TLS key"},
		{"proof substitution", nil, "proof certificate"},
		{"spec substitution", nil, "specification"},
		{"ELF substitution", nil, "executable"},
		{"invalid signature", nil, "authenticate Nitro quote"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			timer := time.AfterFunc(5*time.Second, func() { client.Close() })
			defer timer.Stop()
			// Model only the NSM boundary. Real COSE authentication is tested
			// against a signed AWS fixture in internal/quote.
			a := testBuild()
			attest := func(nonce, key, binding []byte) ([]byte, error) {
				c := quote.Claims{Nonce: nonce, PublicKey: bytes.Clone(key), UserData: binding,
					Timestamp: time.Now(), PCRs: map[uint][]byte{}}
				for i, pcr := range policy.expected {
					c.PCRs[i] = bytes.Clone(pcr)
				}
				if tc.mutate != nil {
					tc.mutate(&c)
				}
				// Mutate evidence in transit after the commitment was made.
				switch tc.name {
				case "proof substitution":
					a.Proof[0] ^= 1
				case "spec substitution":
					a.Spec[0] ^= 1
				case "ELF substitution":
					a.Init[0] ^= 1
				}
				return json.Marshal(c)
			}
			called := false
			done := make(chan error, 1)
			go func() {
				defer server.Close()
				done <- Serve(server, a, attest, func(data []byte) ([]byte, error) {
					called = true
					return append([]byte("received "), data...), nil
				})
			}()
			verify := func(doc []byte, _ time.Time) (*quote.Claims, error) {
				var c quote.Claims
				return &c, json.Unmarshal(doc, &c)
			}
			if tc.name == "invalid signature" {
				verify = quote.Verify
			}
			input := &inputSpy{source: strings.NewReader("secret")}
			output, err := exchange(client, policy, testBuild(), input, verify)
			client.Close()
			serverErr := <-done
			if input.read != (tc.reject == "") {
				t.Fatalf("input read = %v, rejection = %q", input.read, tc.reject)
			}
			if tc.reject == "" {
				if err != nil || serverErr != nil || string(output) != "received secret" {
					t.Fatalf("client: %v, server: %v, output: %q", err, serverErr, output)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.reject) || called || output != nil {
				t.Fatalf("client: %v, server: %v, application called: %v", err, serverErr, called)
			}
		})
	}
}

func TestBadFraming(t *testing.T) {
	for _, s := range []string{"", "000000", "ffffffff", "0000000201"} {
		data, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := readFrame(bytes.NewReader(data), maxQuote); err == nil {
			t.Errorf("accepted bad frame %s", s)
		}
	}
}
