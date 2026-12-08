// Package sshca holds the Portal-certificate SSH CA and signs short-lived user certificates
// (design section 4.6, PROTOCOL.md section 5). The CA private key is stored sealed with
// AES-256-GCM under a key from the environment (CONNECT_SSH_CA_SEAL_KEY), never in plain text.
package sshca

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// CertLifetime is the user certificate lifetime. One hour (PROTOCOL.md 12.1c, H4): a revoked or disabled person
// keeps a certificate for at most this long, and clients mint a new one before it ends.
const CertLifetime = time.Hour

// clockSlack is subtracted from ValidAfter to tolerate small clock differences on targets.
const clockSlack = time.Minute

// SealKeySize is the AES-256 key size for sealing the CA private key.
const SealKeySize = 32

// Authority signs user certificates with the active CA.
type Authority struct {
	st     *store.Store
	signer ssh.Signer
	public string
	now    func() time.Time
}

// Request is a user public key to certify.
type Request struct {
	PublicKey  string
	KeyID      string
	Principals []string
	// ValidUntil, when set and earlier than the default lifetime, ends the certificate (a terminal key's expiry,
	// PROTOCOL.md 12.8). A value not after the signing time is refused.
	ValidUntil time.Time
	// SourceAddress, when set, becomes the OpenSSH critical option source-address: a comma-separated CIDR list the
	// connecting address must match. Browser terminal certificates name loopback, where hsulabd dials sshd.
	SourceAddress string
}

// Result is the signed certificate.
type Result struct {
	Certificate string
	ValidBefore time.Time
}

// Open loads the active CA. If none exists and create is true, a new Ed25519 CA is generated and stored.
func Open(ctx context.Context, st *store.Store, sealKey []byte, create bool, now func() time.Time) (*Authority, error) {
	if len(sealKey) != SealKeySize {
		return nil, fmt.Errorf("sshca: seal key must be %d bytes", SealKeySize)
	}
	if now == nil {
		now = time.Now
	}
	q := st.Queries()
	row, err := q.GetActiveSSHCA(ctx)
	if err != nil {
		if !store.IsNoRows(err) {
			return nil, err
		}
		if !create {
			return nil, errors.New("sshca: no active CA and creation disabled")
		}
		if row, err = createCA(ctx, q, sealKey); err != nil {
			return nil, err
		}
	}
	priv, err := unseal(sealKey, row.SealedPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("sshca: unseal CA key: %w", err)
	}
	signer, err := ssh.NewSignerFromKey(ed25519.PrivateKey(priv))
	if err != nil {
		return nil, fmt.Errorf("sshca: CA signer: %w", err)
	}
	pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	if pub != row.PublicKey {
		return nil, errors.New("sshca: stored CA public key does not match its private key")
	}
	return &Authority{st: st, signer: signer, public: pub, now: now}, nil
}

func createCA(ctx context.Context, q *db.Queries, sealKey []byte) (db.SshCaKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return db.SshCaKey{}, err
	}
	sealed, err := seal(sealKey, priv)
	if err != nil {
		return db.SshCaKey{}, err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return db.SshCaKey{}, err
	}
	pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	return q.InsertSSHCAKey(ctx, db.InsertSSHCAKeyParams{PublicKey: pub, SealedPrivateKey: sealed, Active: true})
}

// CAPublicKey returns the active CA public key in OpenSSH format.
func (a *Authority) CAPublicKey(_ context.Context) (string, error) {
	return a.public, nil
}

// Sign certifies a user public key for CertLifetime (or until ValidUntil, when earlier). Only ed25519 and ecdsa-sha2-nistp256 keys are accepted.
func (a *Authority) Sign(_ context.Context, req Request) (Result, error) {
	if len(req.Principals) == 0 {
		return Result{}, errors.New("sshca: no principals")
	}
	pub, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(req.PublicKey))
	if err != nil || len(bytes.TrimSpace(rest)) != 0 {
		return Result{}, errors.New("sshca: public key is not one OpenSSH key line")
	}
	switch pub.Type() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256:
	default:
		return Result{}, fmt.Errorf("sshca: key type %s is not accepted", pub.Type())
	}
	now := a.now()
	validBefore := now.Add(CertLifetime)
	if !req.ValidUntil.IsZero() && req.ValidUntil.Before(validBefore) {
		validBefore = req.ValidUntil
	}
	if !validBefore.After(now) {
		return Result{}, errors.New("sshca: certificate would already have expired")
	}
	cert := &ssh.Certificate{
		Key:             pub,
		Serial:          uint64(now.UnixNano()),
		CertType:        ssh.UserCert,
		KeyId:           req.KeyID,
		ValidPrincipals: req.Principals,
		ValidAfter:      uint64(now.Add(-clockSlack).Unix()), //nolint:gosec // values bounded by validation or by the database type
		ValidBefore:     uint64(validBefore.Unix()),          //nolint:gosec // values bounded by validation or by the database type
		Permissions: ssh.Permissions{
			Extensions: map[string]string{"permit-pty": "", "permit-port-forwarding": ""},
		},
	}
	if req.SourceAddress != "" {
		cert.CriticalOptions = map[string]string{"source-address": req.SourceAddress}
	}
	if err := cert.SignCert(rand.Reader, a.signer); err != nil {
		return Result{}, fmt.Errorf("sshca: sign: %w", err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))
	return Result{Certificate: line, ValidBefore: validBefore}, nil
}

func seal(key, plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plain, []byte("hsulab-connect ssh ca")), nil
}

func unseal(key, sealed []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(sealed) < gcm.NonceSize() {
		return nil, errors.New("sealed key too short")
	}
	nonce, body := sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():]
	return gcm.Open(nil, nonce, body, []byte("hsulab-connect ssh ca"))
}
