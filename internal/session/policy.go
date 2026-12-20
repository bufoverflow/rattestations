package session

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/bufoverflow/rattestations/internal/quote"
)

type Policy struct {
	expected map[uint][]byte
}

// ParsePolicy reads a trusted nitro-cli describe-eif report. A signing
// certificate measurement, when provided, becomes mandatory as well.
func ParsePolicy(report []byte) (Policy, error) {
	var image struct {
		Measurements   map[string]string
		CheckCRC       *bool
		IsSigned       bool
		SignatureCheck *bool
	}
	if err := json.Unmarshal(report, &image); err != nil {
		return Policy{}, err
	}
	if image.CheckCRC != nil && !*image.CheckCRC {
		return Policy{}, errors.New("image CRC check failed")
	}
	if image.SignatureCheck != nil && !*image.SignatureCheck {
		return Policy{}, errors.New("image signature check failed")
	}
	if image.IsSigned && image.SignatureCheck == nil {
		return Policy{}, errors.New("missing signature check for signed image")
	}
	if (image.IsSigned || image.SignatureCheck != nil) && image.Measurements["PCR8"] == "" {
		return Policy{}, errors.New("missing PCR8 for signed image")
	}
	return NewPolicy(image.Measurements)
}

// NewPolicy rejects incomplete and debug measurements in either policy mode.
func NewPolicy(measurements map[string]string) (Policy, error) {
	p := Policy{expected: make(map[uint][]byte)}
	for _, index := range []uint{0, 1, 2, 8} {
		name := fmt.Sprintf("PCR%d", index)
		value, present := measurements[name]
		if index == 8 && !present {
			continue
		}
		actual, err := hex.DecodeString(value)
		if err != nil || len(actual) != sha512.Size384 || bytes.Equal(actual, make([]byte, sha512.Size384)) {
			return Policy{}, fmt.Errorf("missing, malformed or debug %s in policy", name)
		}
		p.expected[index] = actual
	}
	return p, nil
}

func (p Policy) check(c *quote.Claims, now time.Time, nonce, binding []byte) error {
	if now.Sub(c.Timestamp) > time.Minute || c.Timestamp.Sub(now) > 5*time.Second {
		return errors.New("Nitro document is stale or from the future")
	}
	if len(nonce) != nonceSize || !bytes.Equal(c.Nonce, nonce) {
		return errors.New("wrong attestation challenge")
	}
	if len(p.expected) < 3 {
		return errors.New("missing PCR policy")
	}
	for index, want := range p.expected {
		if !bytes.Equal(c.PCRs[index], want) {
			return fmt.Errorf("PCR%d mismatch", index)
		}
	}
	if !bytes.Equal(c.UserData, binding) {
		return errors.New("signed user_data does not match the proved specification and executable")
	}
	if len(c.PublicKey) != ed25519.PublicKeySize || bytes.Equal(c.PublicKey, make([]byte, ed25519.PublicKeySize)) {
		return errors.New("missing or invalid Ed25519 session key")
	}
	return nil
}
