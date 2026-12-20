package session

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"time"

	"github.com/bufoverflow/rattestations/internal/quote"
)

const nonceSize = 32

type Attest func(nonce, publicKey, userData []byte) ([]byte, error)

// Serve accepts one challenge and runs one bounded stdin/stdout transaction.
// A fresh TLS signing key lives only for this connection.
func Serve(conn net.Conn, a Artifacts, attest Attest, run func([]byte) ([]byte, error)) error {
	if err := conn.SetDeadline(time.Now().Add(2 * time.Minute)); err != nil {
		return err
	}
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(conn, nonce); err != nil {
		return err
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	document, err := attest(nonce, public, a.Binding())
	if err != nil {
		return err
	}
	if err := a.writeEvidence(conn, document); err != nil {
		return err
	}

	now := time.Now()
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(3 * time.Minute),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, public, private)
	if err != nil {
		return err
	}
	channel := tls.Server(conn, &tls.Config{
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		Certificates:           []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: private}},
	})
	if err := channel.Handshake(); err != nil {
		return err
	}
	input, err := readFrame(channel, MaxIO)
	if err != nil {
		return err
	}
	output, err := run(input)
	if err != nil {
		return err
	}
	if len(output) > MaxIO {
		return errors.New("application output exceeds limit")
	}
	return writeFrame(channel, output)
}

// Exchange sends input only after authenticating the NSM, matching a local
// proved build, and verifying possession of the exact key in the quote.
func Exchange(conn net.Conn, policy Policy, proved Artifacts, input []byte) ([]byte, error) {
	if len(input) > MaxIO {
		return nil, errors.New("application input exceeds limit")
	}
	return ExchangeFrom(conn, policy, proved, bytes.NewReader(input))
}

// ExchangeFrom reads input only after authenticating the attested TLS peer.
// The input must reach EOF within the quote's release window.
func ExchangeFrom(conn net.Conn, policy Policy, proved Artifacts, input io.Reader) ([]byte, error) {
	return exchange(conn, policy, proved, input, quote.Verify)
}

func exchange(conn net.Conn, policy Policy, proved Artifacts, input io.Reader,
	verify func([]byte, time.Time) (*quote.Claims, error)) ([]byte, error) {
	if err := conn.SetDeadline(time.Now().Add(2 * time.Minute)); err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceSize)
	rand.Read(nonce)
	if _, err := conn.Write(nonce); err != nil {
		return nil, err
	}
	document, err := readFrame(conn, maxQuote)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	claims, err := verify(document, now)
	if err != nil {
		return nil, fmt.Errorf("authenticate Nitro quote: %w", err)
	}
	if err := policy.check(claims, now, nonce, proved.Binding()); err != nil {
		return nil, err
	}
	// A slow relay must not extend the release window during evidence
	// transfer or TLS negotiation.
	expires := claims.Timestamp.Add(time.Minute)
	if err := conn.SetDeadline(expires); err != nil {
		return nil, err
	}
	if err := proved.match(conn); err != nil {
		return nil, err
	}

	channel := tls.Client(conn, &tls.Config{
		MinVersion: tls.VersionTLS13,
		// The trust anchor is the attested raw Ed25519 key. TLS 1.3 verifies
		// CertificateVerify against this key before releasing application data.
		InsecureSkipVerify: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) != 1 {
				return errors.New("expected one TLS certificate")
			}
			key, ok := state.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
			if !ok || !bytes.Equal(key, claims.PublicKey) {
				return errors.New("TLS key differs from the signed Nitro public_key")
			}
			return nil
		},
	})
	if err := channel.Handshake(); err != nil {
		return nil, err
	}
	if !time.Now().Before(expires) {
		return nil, errors.New("Nitro document expired before input release")
	}
	data, err := io.ReadAll(io.LimitReader(input, MaxIO+1))
	if err != nil {
		return nil, fmt.Errorf("read application input: %w", err)
	}
	if len(data) > MaxIO {
		return nil, errors.New("application input exceeds limit")
	}
	if err := writeFrame(channel, data); err != nil {
		return nil, err
	}
	if err := conn.SetReadDeadline(time.Now().Add(65 * time.Second)); err != nil {
		return nil, err
	}
	return readFrame(channel, MaxIO)
}
