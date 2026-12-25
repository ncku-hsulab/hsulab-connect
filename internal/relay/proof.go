package relay

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// Directory proof (PROTOCOL.md 12.1a, I2 follow-ups). A daemon asks for the signed Portal directory
// snapshot and its key set. The relay reads the last envelope connect-api verified and forwards the
// bytes unchanged. The daemon verifies the Portal signature itself; the relay is not trusted for it.
const (
	// proofMaxBytes bounds the connect-api answer. The snapshot holds every signed revocation with its signer's chain,
	// about 1.3 KB a link: 16 MiB hold 40 revocations by chains of 300 links. The body travels as a JSON string, and the
	// factor leaves room for its escaping.
	proofMaxBytes = 2 * maxFrameBytes
	// proofMaxBody is the largest snapshot that fits a frame with its signature and key ID.
	proofMaxBody = maxFrameBytes - 4<<10
	// proofSigLen is the length of an Ed25519 signature.
	proofSigLen = 64
)

// directoryProofDoc is the connect-api answer of GET /internal/directory-proof.
type directoryProofDoc struct {
	Body      string          `json:"body"`
	Signature string          `json:"signature"`
	KID       string          `json:"kid"`
	JWKS      json.RawMessage `json:"jwks"`
}

// serveDirectoryProof answers one DirectoryProofRequest. The fetch runs off the control loop so a
// slow connect-api never delays other messages on the carrier.
func (r *Relay) serveDirectoryProof(c *carrier) {
	go func() {
		timeout := r.cfg.ProofTimeout
		if timeout <= 0 {
			timeout = 2 * time.Second
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		doc, err := r.sharedDirectoryProof(ctx)
		if err != nil {
			r.log.Warn("directory proof not served", "code", "directory_proof_unavailable", "machine", c.machineID, "error", err.Error())
			return
		}
		_ = c.send(&controlv1.Envelope{Body: &controlv1.Envelope_DirectoryProof{DirectoryProof: &controlv1.DirectoryProof{
			Body: doc.body, Signature: doc.signature, Kid: doc.kid,
		}}})
		_ = c.send(&controlv1.Envelope{Body: &controlv1.Envelope_PortalKeys{PortalKeys: &controlv1.PortalKeys{Jwks: doc.jwks}}})
	}()
}

// adminGrant is the pseudo-grant of administrator streams (PROTOCOL.md 12.7, 12.28).
const adminGrant = "admin"

// pushDirectoryProof sends the newest directory proof to every online daemon, unasked. The cached answer is dropped
// first: the change that calls it was written in the transaction that stored the new proof.
func (r *Relay) pushDirectoryProof() {
	r.proofs.mu.Lock()
	r.proofs.at = time.Time{}
	r.proofs.mu.Unlock()
	for _, id := range r.hub.onlineMachines() {
		if c := r.hub.activeCarrier(id); c != nil {
			r.serveDirectoryProof(c)
		}
	}
}

// proofBundle is the decoded answer, ready for the control messages.
type proofBundle struct {
	body      []byte
	signature []byte
	kid       string
	jwks      []byte
}

// sharedDirectoryProof returns the cached proof when it is fresh, or joins the one fetch in flight, so that many
// machines asking at once cause one connect-api request (audit F5).
func (r *Relay) sharedDirectoryProof(ctx context.Context) (proofBundle, error) {
	p := &r.proofs
	for {
		p.mu.Lock()
		if !p.at.IsZero() && time.Since(p.at) < proofCacheFor {
			b, err := p.bundle, p.err
			p.mu.Unlock()
			return b, err
		}
		if wait := p.inflight; wait != nil {
			p.mu.Unlock()
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return proofBundle{}, ctx.Err()
			}
		}
		done := make(chan struct{})
		p.inflight = done
		p.mu.Unlock()
		b, err := r.fetchDirectoryProof(ctx)
		p.mu.Lock()
		p.inflight = nil
		p.bundle, p.err, p.at = b, err, time.Now()
		p.mu.Unlock()
		close(done)
		return b, err
	}
}

// fetchDirectoryProof reads GET /internal/directory-proof from connect-api. Errors carry no body.
func (r *Relay) fetchDirectoryProof(ctx context.Context) (proofBundle, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.cfg.FeedURL+"/internal/directory-proof", nil)
	if err != nil {
		return proofBundle{}, err
	}
	resp, err := r.feedHTTP.Do(req)
	if err != nil {
		return proofBundle{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return proofBundle{}, errors.New("directory proof status")
	}
	var doc directoryProofDoc
	if err := json.NewDecoder(io.LimitReader(resp.Body, proofMaxBytes)).Decode(&doc); err != nil {
		return proofBundle{}, errors.New("directory proof body")
	}
	sig, err := policy.DecodeBase64URL(doc.Signature)
	if err != nil || len(sig) != proofSigLen || doc.Body == "" || doc.KID == "" || len(doc.JWKS) == 0 {
		return proofBundle{}, errors.New("directory proof invalid")
	}
	if len(doc.Body) > proofMaxBody {
		return proofBundle{}, errors.New("directory proof larger than a control frame")
	}
	return proofBundle{body: []byte(doc.Body), signature: sig, kid: doc.KID, jwks: doc.JWKS}, nil
}
