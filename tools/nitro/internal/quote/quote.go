// Package quote authenticates AWS Nitro Enclaves attestation documents.
package quote

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// SHA-256 of the DER commercial AWS Nitro Enclaves Root-G1 certificate.
// https://docs.aws.amazon.com/enclaves/latest/user/verify-root.html
const rootFingerprint = "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b"

// Claims are signed by Nitro. Callers must check freshness, the challenge,
// the expected measurements and the application-specific data and key.
type Claims struct {
	PCRs      map[uint][]byte
	Nonce     []byte
	PublicKey []byte
	UserData  []byte
	Timestamp time.Time
}

type sign1 struct {
	_           struct{} `cbor:",toarray"`
	Protected   cbor.ByteString
	Unprotected map[int]any
	Payload     cbor.ByteString
	Signature   cbor.ByteString
}

type payload struct {
	ModuleID    string                  `cbor:"module_id"`
	Timestamp   int64                   `cbor:"timestamp"`
	Digest      string                  `cbor:"digest"`
	PCRs        map[any]cbor.ByteString `cbor:"pcrs"`
	Certificate cbor.ByteString         `cbor:"certificate"`
	CABundle    []cbor.ByteString       `cbor:"cabundle"`
	PublicKey   cbor.ByteString         `cbor:"public_key"`
	UserData    cbor.ByteString         `cbor:"user_data"`
	Nonce       cbor.ByteString         `cbor:"nonce"`
}

// Verify authenticates the embedded COSE_Sign1 payload at the verifier's
// current time. The time in the document never selects the verification time.
func Verify(document []byte, now time.Time) (*Claims, error) {
	if len(document) == 0 || len(document) > 16*1024 {
		return nil, errors.New("invalid Nitro attestation document size")
	}
	// Nitro emits untagged Sign1 or a single COSE_Sign1 tag (18).
	if document[0] == 0xd2 {
		document = document[1:]
	}
	decoder, err := cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		IndefLength:       cbor.IndefLengthForbidden,
		TagsMd:            cbor.TagsForbidden,
		MaxNestedLevels:   8,
		MaxArrayElements:  16,
		MaxMapPairs:       32,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
		FieldNameMatching: cbor.FieldNameMatchingCaseSensitive,
	}.DecMode()
	if err != nil {
		return nil, err
	}
	var quote sign1
	if err := decoder.Unmarshal(document, &quote); err != nil {
		return nil, fmt.Errorf("decode COSE_Sign1: %w", err)
	}
	// The Nitro profile has protected {1: -35} (ES384) and unprotected {}.
	if quote.Protected != "\xa1\x01\x38\x22" || quote.Unprotected == nil || len(quote.Unprotected) != 0 {
		return nil, errors.New("invalid Nitro COSE_Sign1 headers")
	}
	if len(quote.Signature) != 96 {
		return nil, errors.New("invalid ES384 signature length")
	}
	var doc payload
	if err := decoder.Unmarshal(quote.Payload.Bytes(), &doc); err != nil {
		return nil, fmt.Errorf("decode Nitro attestation payload: %w", err)
	}
	key, err := doc.signingKey(now)
	if err != nil {
		return nil, err
	}
	// COSE signs the original protected and payload bytes with empty external AAD.
	signed, err := cbor.Marshal([]any{"Signature1", quote.Protected, []byte{}, quote.Payload})
	if err != nil {
		return nil, err
	}
	digest := sha512.Sum384(signed)
	sig := quote.Signature.Bytes()
	if !ecdsa.Verify(key, digest[:], new(big.Int).SetBytes(sig[:48]), new(big.Int).SetBytes(sig[48:])) {
		return nil, errors.New("invalid Nitro attestation signature")
	}
	if doc.ModuleID == "" || doc.Timestamp <= 0 || doc.Digest != "SHA384" || len(doc.PCRs) == 0 {
		return nil, errors.New("invalid Nitro attestation claims")
	}
	if len(doc.PublicKey) > 1024 || len(doc.UserData) > 512 || len(doc.Nonce) > 512 {
		return nil, errors.New("oversized Nitro attestation claim")
	}
	pcrs := make(map[uint][]byte, len(doc.PCRs))
	for index, value := range doc.PCRs {
		i, ok := index.(uint64)
		if !ok || i >= 32 || len(value) != sha512.Size384 {
			return nil, errors.New("invalid Nitro PCR index or length")
		}
		pcrs[uint(i)] = value.Bytes()
	}
	return &Claims{
		PCRs:      pcrs,
		Timestamp: time.UnixMilli(doc.Timestamp),
		Nonce:     doc.Nonce.Bytes(),
		PublicKey: doc.PublicKey.Bytes(),
		UserData:  doc.UserData.Bytes(),
	}, nil
}

func (doc *payload) signingKey(now time.Time) (*ecdsa.PublicKey, error) {
	// The NSM supplies the root first. Pin its complete DER before adding it
	// to an otherwise empty pool. Never consult host trust stores.
	if len(doc.CABundle) == 0 || fmt.Sprintf("%x", sha256.Sum256(doc.CABundle[0].Bytes())) != rootFingerprint {
		return nil, errors.New("untrusted Nitro attestation root")
	}
	options := x509.VerifyOptions{
		Roots:         x509.NewCertPool(),
		Intermediates: x509.NewCertPool(),
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	for i, der := range doc.CABundle {
		cert, err := parseCertificate(der)
		if err != nil {
			return nil, err
		}
		if !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, errors.New("invalid Nitro CA certificate")
		}
		if i == 0 {
			options.Roots.AddCert(cert)
		} else {
			options.Intermediates.AddCert(cert)
		}
	}
	leaf, err := parseCertificate(doc.Certificate)
	if err != nil {
		return nil, err
	}
	key, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P384() || leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, errors.New("invalid Nitro signing certificate")
	}
	chains, err := leaf.Verify(options)
	if err != nil {
		return nil, fmt.Errorf("verify Nitro certificate chain: %w", err)
	}
	// Require the entire root-first bundle to match the validated path.
	if len(chains) != 1 || len(chains[0]) != len(doc.CABundle)+1 {
		return nil, errors.New("unexpected Nitro certificate path")
	}
	for i, der := range doc.CABundle {
		if !bytes.Equal(chains[0][len(doc.CABundle)-i].Raw, der.Bytes()) {
			return nil, errors.New("out-of-order Nitro certificate path")
		}
	}
	return key, nil
}

func parseCertificate(der cbor.ByteString) (*x509.Certificate, error) {
	if len(der) == 0 || len(der) > 1024 {
		return nil, errors.New("invalid Nitro certificate size")
	}
	cert, err := x509.ParseCertificate(der.Bytes())
	if err != nil {
		return nil, fmt.Errorf("parse Nitro certificate: %w", err)
	}
	return cert, nil
}
