// Command genvectors writes the deterministic test vectors in testdata/vectors.
//
// Keys are derived from fixed labels (SHA-256 of "hsulab-connect test vector: <label>") and are
// test-only: they are never used for anything real and no private key material is written to
// the vector files. ECDSA signatures use fresh randomness, so regenerating changes those bytes
// only; the vectors are checked by pkg/policy's tests, not by byte comparison.
//
// Usage: go run ./tools/genvectors testdata/vectors
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/ncku-hsulab/hsulab-connect/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/pkg/wordlist"
)

const formatName = "hsulab-vectors/1"

// Fixed identifiers. All are documented in testdata/vectors/README.md.
const (
	machineID        = "7d1f4c52-3a8e-4b6d-9c21-5e0a8f2b9d10"
	userA            = "5a9e2b41-0c7d-4f3e-8b65-1d2c3e4f5a60"
	userB            = "9c3d7e10-6b2a-4d8f-a4c1-2e3f4a5b6c70"
	grantOne         = "11111111-2222-4333-8444-555555555501"
	grantTwo         = "11111111-2222-4333-8444-555555555502"
	grantRevoke      = "11111111-2222-4333-8444-555555555503"
	vectorJoinRecord = "3f2a1b0c-9d8e-4f7a-8b6c-5d4e3f2a1b0c"
	removalID        = "6e0b9d2a-4c1f-4e8b-9a7d-3f5c2b1e0d99"
	rpID             = "portal.hsulab.net"
	origin           = "https://portal.hsulab.net"
)

// ownerUser is the machine owner fixed by genesis. It is user A (the name userA is shadowed by
// local chains in some builders).
const ownerUser = userA

var (
	now        = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	issuedAt   = time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	grantUntil = time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
)

type keyPair struct {
	ed    ed25519.PrivateKey
	ecdsa *ecdsa.PrivateKey
	pin   policy.PinnedKey
}

func label(name string) []byte {
	sum := sha256.Sum256([]byte("hsulab-connect test vector: " + name))
	return sum[:]
}

func ed25519Key(name string) keyPair {
	priv := ed25519.NewKeyFromSeed(label(name))
	pin, err := policy.NewEd25519Key(priv.Public().(ed25519.PublicKey))
	must(err)
	return keyPair{ed: priv, pin: pin}
}

// es256Passkey is a P-256 passkey key. Its COSE form is the pinned public key.
func es256Passkey(name string) keyPair {
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), label(name))
	must(err)
	pub, err := priv.PublicKey.Bytes() // 0x04 || X || Y
	must(err)
	cose, err := cbor.Marshal(coseKey{Kty: 2, Alg: -7, Crv: 1, X: pub[1:33], Y: pub[33:65]})
	must(err)
	pin, err := policy.NewWebAuthnKey(cose)
	must(err)
	return keyPair{ecdsa: priv, pin: pin}
}

// eddsaPasskey is an Ed25519 passkey (COSE alg -8).
func eddsaPasskey(name string) keyPair {
	priv := ed25519.NewKeyFromSeed(label(name))
	cose, err := cbor.Marshal(coseKey{Kty: 1, Alg: -8, Crv: 6, X: priv.Public().(ed25519.PublicKey)})
	must(err)
	pin, err := policy.NewWebAuthnKey(cose)
	must(err)
	return keyPair{ed: priv, pin: pin}
}

// coseKey mirrors the COSE_Key subset that pkg/policy accepts.
type coseKey struct {
	Kty int64  `cbor:"1,keyasint"`
	Alg int64  `cbor:"3,keyasint"`
	Crv int64  `cbor:"-1,keyasint"`
	X   []byte `cbor:"-2,keyasint"`
	Y   []byte `cbor:"-3,keyasint,omitempty"`
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

// ref returns the signer reference for a key.
func (k keyPair) ref(name string) policy.SignerRef { return k.pin.Ref(name) }

// signEd signs payload with an Ed25519 key pair, producing a signed envelope signature.
func (k keyPair) signEd(payload []byte) policy.Signature {
	sig, err := policy.SignEd25519(k.pin, k.ed, payload)
	must(err)
	return sig
}

// assertion builds a WebAuthn assertion over payload. flags default to UP|UV when zero.
type assertionOpts struct {
	rpID      string
	origin    string
	flags     byte
	challenge string
	typ       string
}

func (k keyPair) assert(payload []byte, o assertionOpts) policy.Signature {
	if o.rpID == "" {
		o.rpID = rpID
	}
	if o.origin == "" {
		o.origin = origin
	}
	if o.flags == 0 {
		o.flags = 0x05
	}
	if o.challenge == "" {
		o.challenge = policy.HashBase64URL(payload)
	}
	if o.typ == "" {
		o.typ = "webauthn.get"
	}
	rp := sha256.Sum256([]byte(o.rpID))
	authData := make([]byte, 0, 37)
	authData = append(authData, rp[:]...)
	authData = append(authData, o.flags)
	authData = binary.BigEndian.AppendUint32(authData, 1)
	clientData, err := json.Marshal(map[string]any{
		"type":        o.typ,
		"challenge":   o.challenge,
		"origin":      o.origin,
		"crossOrigin": false,
	})
	must(err)
	cdHash := sha256.Sum256(clientData)
	message := append(append([]byte{}, authData...), cdHash[:]...)
	var sig []byte
	if k.ecdsa != nil {
		digest := sha256.Sum256(message)
		sig, err = ecdsa.SignASN1(rand.Reader, k.ecdsa, digest[:])
	} else {
		sig = ed25519.Sign(k.ed, message)
	}
	must(err)
	return policy.Signature{
		Type:              policy.KeyTypeWebAuthn,
		KeyID:             k.pin.ID,
		Signature:         policy.EncodeBase64URL(sig),
		AuthenticatorData: policy.EncodeBase64URL(authData),
		ClientDataJSON:    policy.EncodeBase64URL(clientData),
	}
}

// machineKey is the machine's own Ed25519 key (genesis machineKeyId). Test-only.
func machineKey() keyPair { return ed25519Key("machine key") }

// noiseKeyB64 is a test X25519 Noise key for a named device or machine (32 bytes, base64url).
func noiseKeyB64(name string) string { return policy.EncodeBase64URL(label("noise: " + name)) }

// sign signs payload with k: Ed25519 directly, or a passkey assertion with UP and UV.
func (k keyPair) sign(payload []byte) policy.Signature {
	if k.pin.Type == policy.KeyTypeWebAuthn {
		return k.assert(payload, assertionOpts{})
	}
	return k.signEd(payload)
}

// proof wraps device-link envelopes into one chain proof.
func proof(links ...policy.Envelope) []policy.ChainProof {
	return []policy.ChainProof{{Links: links}}
}

// policyPayload builds a canonical machine-policy document.
func policyPayload(version uint64, prevHash string, signers []policy.SignerChain, grants []policy.Grant) []byte {
	return policyPayloadWithKey(version, prevHash, machineKey().pin.ID, signers, grants)
}

// policyPayloadWithKey is policyPayload with an explicit machineKeyId (for negative vectors).
func policyPayloadWithKey(version uint64, prevHash, machineKeyID string, signers []policy.SignerChain, grants []policy.Grant) []byte {
	return policyPayloadFull(version, prevHash, machineKeyID, ownerUser, signers, grants)
}

// policyPayloadFull is policyPayloadWithKey with an explicit ownerUserId (for negative vectors).
func policyPayloadFull(version uint64, prevHash, machineKeyID, owner string, signers []policy.SignerChain, grants []policy.Grant) []byte {
	doc := policy.MachinePolicy{
		Type:          policy.TypeMachinePolicy,
		MachineID:     machineID,
		MachineKeyID:  machineKeyID,
		NoiseKeyID:    policy.KeyIDFor(label("noise: machine")),
		OwnerUserID:   owner,
		Version:       version,
		PrevHash:      prevHash,
		Kind:          "LAB",
		Signers:       signers,
		AdminsAllowed: policy.AdminsAllowed{Tunnel: false, SSHAccounts: []string{}},
		SSH: policy.SSHPolicy{
			Enabled:      true,
			PortalCert:   false,
			AccountMap:   []policy.AccountMap{},
			SharedServer: policy.SharedServer{Enabled: false, Groups: []string{}},
		},
		Services:     []policy.Service{{Name: "jupyter", Protocol: "HTTP", Port: 8888, PublicRoute: false}},
		OwnerAnyPort: false,
		Grants:       grants,
		IssuedAt:     policy.NewTimestamp(issuedAt),
	}
	out, err := jcs.Marshal(doc)
	must(err)
	return out
}

func grant(id, user, root string) policy.Grant {
	exp := policy.NewTimestamp(grantUntil)
	return policy.Grant{
		ID:          id,
		Grantee:     policy.Grantee{Type: "user", ID: user, ChainRootKeyID: root},
		Permissions: []string{"VIEW", "FORWARD"},
		SSHAccounts: []string{},
		ExpiresAt:   &exp,
	}
}

// stateJSON is the chain state a vector starts from.
type stateJSON struct {
	MachineID         string               `json:"machineId"`
	MachineKeyID      string               `json:"machineKeyId"`
	OwnerUserID       string               `json:"ownerUserId"`
	Version           uint64               `json:"version"`
	HeadHash          string               `json:"headHash"`
	Signers           []policy.SignerChain `json:"signers"`
	RevokedGrantIDs   []string             `json:"revokedGrantIds"`
	RevokedDeviceKeys []revokedKeyJSON     `json:"revokedDeviceKeys"`
	// MachinePublicKey is the machine's Ed25519 key (base64url). Empty means the machine key is not pinned.
	MachinePublicKey string `json:"machinePublicKey,omitempty"`
}

// revokedKeyJSON is a device key revoked on the feed, with the chain length at revocation.
type revokedKeyJSON struct {
	KeyID             string `json:"keyId"`
	RevokedAtChainSeq uint64 `json:"revokedAtChainSeq"`
}

type expectJSON struct {
	Accept   bool   `json:"accept,omitempty"`
	Reject   string `json:"reject,omitempty"`
	Version  uint64 `json:"version,omitempty"`
	HeadHash string `json:"headHash,omitempty"`
}

type stepJSON struct {
	Name     string          `json:"name"`
	Envelope policy.Envelope `json:"envelope"`
	Expect   expectJSON      `json:"expect"`
}

type verifierJSON struct {
	RPID    string   `json:"rpId"`
	Origins []string `json:"origins"`
}

type policyCase struct {
	Name     string       `json:"name"`
	Now      string       `json:"now"`
	Verifier verifierJSON `json:"verifier"`
	Initial  stateJSON    `json:"initial"`
	Steps    []stepJSON   `json:"steps"`
}

type policyFile struct {
	Format string       `json:"format"`
	Suite  string       `json:"suite"`
	Cases  []policyCase `json:"cases"`
}

func verifier() verifierJSON { return verifierJSON{RPID: rpID, Origins: []string{origin}} }

func nowString() string { return now.Format("2006-01-02T15:04:05Z") }

// machineLinkPayload builds a canonical MACHINE-kind device link (a user chain link to a machine key).
func machineLinkPayload(userID string, seq uint64, prev string, newKey policy.SignerRef, noise, label string) []byte {
	link := policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: userID, ChainSeq: seq, PrevHash: prev, NewKey: newKey, NoiseKey: noise, Label: label, Kind: policy.KindMachine,
	}
	out, err := jcs.Marshal(link)
	must(err)
	return out
}

// devicePayload builds a canonical device-link document. noise is the CLI key's Noise key (empty for passkeys).
func devicePayload(userID string, seq uint64, prev string, newKey policy.SignerRef, noise, label string) []byte {
	link := policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: userID, ChainSeq: seq, PrevHash: prev, NewKey: newKey, NoiseKey: noise, Label: label,
	}
	out, err := jcs.Marshal(link)
	must(err)
	return out
}

// userChain is a device chain for one user: the self-signed CLI root and any links added to it.
type userChain struct {
	userID string
	root   keyPair
	links  []policy.Envelope // links[0] is the root
	head   string
}

func newUserChain(userID string, root keyPair, name string) *userChain {
	payload := devicePayload(userID, 0, "", root.ref(name), noiseKeyB64(name), name)
	c := &userChain{userID: userID, root: root}
	c.links = []policy.Envelope{policy.NewEnvelope(payload, root.signEd(payload))}
	c.head = policy.HashBase64URL(payload)
	return c
}

// add appends a link adding newKey, signed by signer (a key already in the chain).
func (c *userChain) add(signer keyPair, newKey keyPair, name string) {
	noise := ""
	if newKey.pin.Type == policy.KeyTypeEd25519 {
		noise = noiseKeyB64(name)
	}
	payload := devicePayload(c.userID, uint64(len(c.links)), c.head, newKey.pin.Ref(name), noise, name)
	c.links = append(c.links, policy.NewEnvelope(payload, signer.sign(payload)))
	c.head = policy.HashBase64URL(payload)
}

// pins returns the signer entry that pins this chain.
func (c *userChain) pin() policy.SignerChain {
	return policy.SignerChain{UserID: c.userID, RootKeyID: c.root.pin.ID}
}

func policyChainCases() []policyCase {
	// User A: root A (CLI), device A2 (CLI) added by root.
	userA := newUserChain(userA, ed25519Key("device A root"), "A root")
	a2 := ed25519Key("device A2")
	userA.add(userA.root, a2, "A2")
	// User B: root B only.
	userB := newUserChain(userB, ed25519Key("device B root"), "B root")
	chainA := proof(userA.links...)

	pinA := userA.pin()
	pinB := userB.pin()
	genesis := stateJSON{MachineID: machineID, OwnerUserID: ownerUser, MachineKeyID: machineKey().pin.ID, Version: 0, Signers: []policy.SignerChain{pinA}, RevokedGrantIDs: []string{}, RevokedDeviceKeys: []revokedKeyJSON{}}

	p1 := policyPayload(1, "", []policy.SignerChain{pinA}, []policy.Grant{grant(grantOne, userA.userID, userA.root.pin.ID)})
	s1 := policy.Envelope{Payload: policy.EncodeBase64URL(p1), Signatures: []policy.Signature{a2.sign(p1)}, Chains: chainA}
	h1 := policy.HashBase64URL(p1)

	p2 := policyPayload(2, h1, []policy.SignerChain{pinA, pinB}, []policy.Grant{grant(grantOne, userA.userID, userA.root.pin.ID), grant(grantTwo, userB.userID, userB.root.pin.ID)})
	s2 := policy.Envelope{Payload: policy.EncodeBase64URL(p2), Signatures: []policy.Signature{a2.sign(p2)}, Chains: chainA}
	h2 := policy.HashBase64URL(p2)

	p3 := policyPayload(3, h2, []policy.SignerChain{pinB}, []policy.Grant{grant(grantTwo, userB.userID, userB.root.pin.ID)})
	s3 := policy.Envelope{Payload: policy.EncodeBase64URL(p3), Signatures: []policy.Signature{userB.root.sign(p3)}, Chains: proof(userB.links...)}
	h3 := policy.HashBase64URL(p3)

	// Local reset (I4 follow-ups): after a chain reset the machine key, pinned in the state, signs the next
	// version and re-pins the signer set to user B. Without a pinned machine key the same document is refused.
	machinePub := policy.EncodeBase64URL(machineKey().pin.Public)
	resetGenesis := genesis
	resetGenesis.MachinePublicKey = machinePub
	p2reset := policyPayload(2, h1, []policy.SignerChain{pinB}, []policy.Grant{grant(grantTwo, userB.userID, userB.root.pin.ID)})
	sReset := policy.Envelope{Payload: policy.EncodeBase64URL(p2reset), Signatures: []policy.Signature{machineKey().sign(p2reset)}}
	unpinned := genesis
	unpinned.MachinePublicKey = ""

	cases := []policyCase{{
		Name:     "local reset: machine-key signature re-pins signers after v1",
		Now:      nowString(),
		Verifier: verifier(),
		Initial:  resetGenesis,
		Steps: []stepJSON{
			{Name: "v1 by device A2 (chain root A)", Envelope: s1, Expect: expectJSON{Accept: true, Version: 1, HeadHash: h1}},
			{Name: "v2 signed only by the pinned machine key re-pins to chain B", Envelope: sReset, Expect: expectJSON{Accept: true, Version: 2, HeadHash: policy.HashBase64URL(p2reset)}},
		},
	}, {
		Name:     "local reset: machine key not pinned in the state is refused",
		Now:      nowString(),
		Verifier: verifier(),
		Initial:  unpinned,
		Steps: []stepJSON{
			{Name: "v1 by device A2 (chain root A)", Envelope: s1, Expect: expectJSON{Accept: true, Version: 1, HeadHash: h1}},
			{Name: "v2 signed by the machine key, not pinned", Envelope: sReset, Expect: expectJSON{Reject: "signer_not_in_previous_set"}},
		},
	}, {
		Name:     "ed25519 chains: device-linked signer, signer-set growth, rotation to another user's chain",
		Now:      nowString(),
		Verifier: verifier(),
		Initial:  genesis,
		Steps: []stepJSON{
			{Name: "v1 by device A2 (chain root A)", Envelope: s1, Expect: expectJSON{Accept: true, Version: 1, HeadHash: h1}},
			{Name: "v2 adds chain B, signed by A2", Envelope: s2, Expect: expectJSON{Accept: true, Version: 2, HeadHash: h2}},
			{Name: "v3 rotates to chain B only, signed by B root", Envelope: s3, Expect: expectJSON{Accept: true, Version: 3, HeadHash: h3}},
		},
	}}

	// Passkey chains: root (CLI) adds an ES256 passkey; root adds an EdDSA passkey on a second user.
	esRoot := ed25519Key("passkey user root ES")
	es := es256Passkey("passkey ES256")
	userES := newUserChain(userA.userID, esRoot, "ES root")
	userES.add(esRoot, es, "passkey ES256")
	pe := policyPayload(1, "", []policy.SignerChain{userES.pin()}, []policy.Grant{grant(grantOne, userA.userID, userA.root.pin.ID)})
	cases = append(cases, policyCase{
		Name:     "webauthn ES256 passkey in a chain signs v1",
		Now:      nowString(),
		Verifier: verifier(),
		Initial:  stateJSON{MachineID: machineID, OwnerUserID: ownerUser, MachineKeyID: machineKey().pin.ID, Version: 0, Signers: []policy.SignerChain{userES.pin()}, RevokedGrantIDs: []string{}, RevokedDeviceKeys: []revokedKeyJSON{}},
		Steps: []stepJSON{{
			Name:     "v1 signed by ES256 passkey with UP and UV",
			Envelope: policy.Envelope{Payload: policy.EncodeBase64URL(pe), Signatures: []policy.Signature{es.assert(pe, assertionOpts{})}, Chains: proof(userES.links...)},
			Expect:   expectJSON{Accept: true, Version: 1, HeadHash: policy.HashBase64URL(pe)},
		}},
	})

	edRoot := ed25519Key("passkey user root EdDSA")
	ed := eddsaPasskey("passkey EdDSA")
	userED := newUserChain(userB.userID, edRoot, "EdDSA root")
	userED.add(edRoot, ed, "passkey EdDSA")
	pd := policyPayload(1, "", []policy.SignerChain{userED.pin()}, []policy.Grant{grant(grantOne, userB.userID, userB.root.pin.ID)})
	cases = append(cases, policyCase{
		Name:     "webauthn EdDSA passkey in a chain signs v1",
		Now:      nowString(),
		Verifier: verifier(),
		Initial:  stateJSON{MachineID: machineID, OwnerUserID: ownerUser, MachineKeyID: machineKey().pin.ID, Version: 0, Signers: []policy.SignerChain{userED.pin()}, RevokedGrantIDs: []string{}, RevokedDeviceKeys: []revokedKeyJSON{}},
		Steps: []stepJSON{{
			Name:     "v1 signed by EdDSA passkey",
			Envelope: policy.Envelope{Payload: policy.EncodeBase64URL(pd), Signatures: []policy.Signature{ed.assert(pd, assertionOpts{})}, Chains: proof(userED.links...)},
			Expect:   expectJSON{Accept: true, Version: 1, HeadHash: policy.HashBase64URL(pd)},
		}},
	})

	cases = append(cases, negativePolicyCases(userA, a2, userB, es, userES)...)
	cases = append(cases, ownerPolicyCases(userA, a2, userB)...)
	return cases
}

// ownerPolicyCases pins the owner at genesis (PROTOCOL.md 12.1, "Genesis owner").
func ownerPolicyCases(userA *userChain, a2 keyPair, userB *userChain) []policyCase {
	pinA := userA.pin()
	chainA := proof(userA.links...)
	machine := machineKey().pin.ID
	grants := []policy.Grant{grant(grantOne, userA.userID, userA.root.pin.ID)}
	genesisNoOwner := policyPayloadFull(1, "", machine, "", []policy.SignerChain{pinA}, grants)
	genesis := policyPayloadFull(1, "", machine, ownerUser, []policy.SignerChain{pinA}, grants)
	gh := policy.HashBase64URL(genesis)
	changedOwner := policyPayloadFull(2, gh, machine, userB.userID, []policy.SignerChain{pinA}, grants)
	atV1 := stateJSON{MachineID: machineID, OwnerUserID: ownerUser, MachineKeyID: machine, Version: 1, HeadHash: gh, Signers: []policy.SignerChain{pinA}, RevokedGrantIDs: []string{}, RevokedDeviceKeys: []revokedKeyJSON{}}
	return []policyCase{
		{
			Name:     "genesis must name the owner",
			Now:      nowString(),
			Verifier: verifier(),
			Initial:  stateJSON{MachineID: machineID, MachineKeyID: machine, Version: 0, Signers: []policy.SignerChain{pinA}, RevokedGrantIDs: []string{}, RevokedDeviceKeys: []revokedKeyJSON{}},
			Steps: []stepJSON{
				{Name: "genesis without ownerUserId", Envelope: policy.Envelope{Payload: policy.EncodeBase64URL(genesisNoOwner), Signatures: []policy.Signature{a2.sign(genesisNoOwner)}, Chains: chainA}, Expect: expectJSON{Reject: "document_invalid"}},
			},
		},
		{
			Name:     "owner cannot change after genesis",
			Now:      nowString(),
			Verifier: verifier(),
			Initial:  atV1,
			Steps: []stepJSON{
				{Name: "v2 names another owner", Envelope: policy.Envelope{Payload: policy.EncodeBase64URL(changedOwner), Signatures: []policy.Signature{a2.sign(changedOwner)}, Chains: chainA}, Expect: expectJSON{Reject: "owner_mismatch"}},
			},
		},
	}
}

func negativePolicyCases(userA *userChain, a2 keyPair, userB *userChain, es keyPair, userES *userChain) []policyCase {
	pinA := userA.pin()
	signersA := []policy.SignerChain{pinA}
	chainA := proof(userA.links...)
	machine := machineKey().pin.ID
	genesis := stateJSON{MachineID: machineID, OwnerUserID: ownerUser, MachineKeyID: machine, Version: 0, Signers: signersA, RevokedGrantIDs: []string{}, RevokedDeviceKeys: []revokedKeyJSON{}}
	oneAt := func(version uint64, head string, signers []policy.SignerChain, revoked []string, revokedKeys []revokedKeyJSON) stateJSON {
		if revoked == nil {
			revoked = []string{}
		}
		if revokedKeys == nil {
			revokedKeys = []revokedKeyJSON{}
		}
		return stateJSON{MachineID: machineID, OwnerUserID: ownerUser, MachineKeyID: machine, Version: version, HeadHash: head, Signers: signers, RevokedGrantIDs: revoked, RevokedDeviceKeys: revokedKeys}
	}
	bogusHead := policy.EncodeBase64URL(label("bogus head"))

	single := func(name string, initial stateJSON, env policy.Envelope, reject string) policyCase {
		return policyCase{
			Name:     name,
			Now:      nowString(),
			Verifier: verifier(),
			Initial:  initial,
			Steps:    []stepJSON{{Name: name, Envelope: env, Expect: expectJSON{Reject: reject}}},
		}
	}
	signedBy := func(payload []byte, k keyPair, chains []policy.ChainProof) policy.Envelope {
		return policy.Envelope{Payload: policy.EncodeBase64URL(payload), Signatures: []policy.Signature{k.sign(payload)}, Chains: chains}
	}

	p := policyPayload(1, "", signersA, []policy.Grant{grant(grantOne, userA.userID, userA.root.pin.ID)})
	validV1 := signedBy(p, a2, chainA)

	// Rollback: an already accepted version 2 is replayed.
	rollbackP := policyPayload(2, bogusHead, signersA, []policy.Grant{grant(grantOne, userA.userID, userA.root.pin.ID)})
	rollback := single("rollback: version 2 replayed at head 2",
		oneAt(2, bogusHead, signersA, nil, nil),
		signedBy(rollbackP, a2, chainA), "policy_rollback")

	// Version gap.
	gapP := policyPayload(3, bogusHead, signersA, []policy.Grant{grant(grantOne, userA.userID, userA.root.pin.ID)})
	gap := single("version gap: 3 after 0", genesis, signedBy(gapP, a2, chainA), "policy_version_gap")

	// Wrong prevHash on the next version.
	wrongPrevP := policyPayload(2, bogusHead, signersA, []policy.Grant{grant(grantOne, userA.userID, userA.root.pin.ID)})
	wrongPrev := single("wrong prevHash", oneAt(1, policy.HashBase64URL(p), signersA, nil, nil),
		signedBy(wrongPrevP, a2, chainA), "policy_prev_hash_mismatch")

	// Signer not in any pinned chain: a valid key that is in no chain at all.
	stranger := ed25519Key("machine signer C")
	strangerP := policyPayload(1, "", signersA, []policy.Grant{grant(grantOne, userA.userID, userA.root.pin.ID)})
	strangerCase := single("signer not in any pinned chain", genesis, signedBy(strangerP, stranger, nil), "signer_not_in_previous_set")

	// Signer in a proven chain whose root is not pinned.
	unpinnedRoot := ed25519Key("unpinned user root")
	unpinned := newUserChain(userB.userID, unpinnedRoot, "unpinned root")
	unpinnedP := policyPayload(1, "", signersA, []policy.Grant{grant(grantOne, userA.userID, userA.root.pin.ID)})
	unpinnedCase := single("signer in a chain whose root is not pinned", genesis,
		signedBy(unpinnedP, unpinnedRoot, proof(unpinned.links...)), "signer_not_in_previous_set")

	// Tampered signature (the chain is valid, the signature is not).
	tamperedSig := a2.sign(p)
	raw, _ := policy.DecodeBase64URL(tamperedSig.Signature)
	raw[0] ^= 0x01
	tamperedSig.Signature = policy.EncodeBase64URL(raw)
	tampered := single("tampered signature", genesis, policy.Envelope{Payload: policy.EncodeBase64URL(p), Signatures: []policy.Signature{tamperedSig}, Chains: chainA}, "signature_invalid")

	// Non-canonical payload: same content with whitespace, validly signed.
	noncanon := indentJSON(p)
	nonCanon := single("payload not canonical", genesis, policy.Envelope{Payload: policy.EncodeBase64URL(noncanon), Signatures: []policy.Signature{a2.sign(noncanon)}, Chains: chainA}, "payload_not_canonical")

	// Revoked grant resurrection: grant grantRevoke was revoked through the feed, and v1 lists it again.
	resP := policyPayload(1, "", signersA, []policy.Grant{grant(grantRevoke, userA.userID, userA.root.pin.ID)})
	resurrect := single("revoked grant resurrection",
		oneAt(0, "", signersA, []string{grantRevoke}, nil),
		signedBy(resP, a2, chainA), "grant_resurrected")

	// Expired grant.
	expired := policy.Grant{
		ID: grantTwo, Grantee: policy.Grantee{Type: "user", ID: userA.userID, ChainRootKeyID: userA.root.pin.ID},
		Permissions: []string{"VIEW"}, SSHAccounts: []string{},
		ExpiresAt: tsPtr(time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)),
	}
	expP := policyPayload(1, "", signersA, []policy.Grant{expired})
	expiredCase := single("expired grant", genesis, signedBy(expP, a2, chainA), "grant_expired")

	// Signer revoked: the signing device was revoked on the feed.
	revSigner := single("signer key revoked", oneAt(0, "", signersA, nil, []revokedKeyJSON{{a2.pin.ID, 2}}),
		signedBy(p, a2, chainA), "signer_revoked")

	// Chain link signed by a revoked key after its revocation: the root was revoked at chain length 1,
	// so the link at index 1 (which adds device A2) was made after the revocation.
	revLink := single("chain link signed by revoked key after revocation", oneAt(0, "", signersA, nil, []revokedKeyJSON{{userA.root.pin.ID, 1}}),
		signedBy(p, a2, chainA), "signer_revoked")

	// Revocation after the link: the root was revoked at chain length 2, so its link at index 1
	// stays valid and A2 may still sign.
	revAfter := policyCase{
		Name: "device linked before its root was revoked stays valid", Now: nowString(), Verifier: verifier(),
		Initial: oneAt(0, "", signersA, nil, []revokedKeyJSON{{userA.root.pin.ID, 2}}),
		Steps:   []stepJSON{{Name: "v1 by A2", Envelope: validV1, Expect: expectJSON{Accept: true, Version: 1, HeadHash: policy.HashBase64URL(p)}}},
	}

	// Genesis without machineKeyId (the field is empty in the signed document).
	noMachineKeyP := policyPayloadWithKey(1, "", "", signersA, []policy.Grant{grant(grantOne, userA.userID, userA.root.pin.ID)})
	noMachineKey := single("genesis without machineKeyId", genesis, signedBy(noMachineKeyP, a2, chainA), "document_invalid")

	// Wrong machineKeyId: a valid document for another machine key.
	wrongKeyP := policyPayloadWithKey(1, "", ed25519Key("other machine key").pin.ID, signersA, []policy.Grant{grant(grantOne, userA.userID, userA.root.pin.ID)})
	wrongKey := single("wrong machineKeyId", genesis, signedBy(wrongKeyP, a2, chainA), "machine_key_mismatch")

	// WebAuthn: bad rpIdHash (assertion made for another relying party).
	esSigners := []policy.SignerChain{userES.pin()}
	esP := policyPayload(1, "", esSigners, []policy.Grant{grant(grantOne, userA.userID, userA.root.pin.ID)})
	esGenesis := stateJSON{MachineID: machineID, OwnerUserID: ownerUser, MachineKeyID: machine, Version: 0, Signers: esSigners, RevokedGrantIDs: []string{}, RevokedDeviceKeys: []revokedKeyJSON{}}
	esEnv := func(o assertionOpts) policy.Envelope {
		return policy.Envelope{Payload: policy.EncodeBase64URL(esP), Signatures: []policy.Signature{es.assert(esP, o)}, Chains: proof(userES.links...)}
	}
	badRP := single("webauthn bad rpIdHash", esGenesis, esEnv(assertionOpts{rpID: "evil.example"}), "webauthn_rp_id_mismatch")

	// WebAuthn: UV flag missing (user presence only).
	noUV := single("webauthn UV missing", esGenesis, esEnv(assertionOpts{flags: 0x01}), "webauthn_user_verification_missing")

	// WebAuthn: wrong origin.
	badOrigin := single("webauthn wrong origin", esGenesis, esEnv(assertionOpts{origin: "https://evil.example"}), "webauthn_origin_mismatch")

	return []policyCase{
		rollback, gap, wrongPrev, strangerCase, unpinnedCase, tampered, nonCanon, resurrect, expiredCase,
		revSigner, revLink, noMachineKey, wrongKey,
		badRP, noUV, badOrigin, revAfter,
		// Control: the valid v1 is accepted, so the negative cases above fail for their stated reason only.
		{
			Name: "control: valid v1 is accepted", Now: nowString(), Verifier: verifier(), Initial: genesis,
			Steps: []stepJSON{{Name: "v1 by A2", Envelope: validV1, Expect: expectJSON{Accept: true, Version: 1, HeadHash: policy.HashBase64URL(p)}}},
		},
	}
}

func tsPtr(t time.Time) *policy.Timestamp {
	ts := policy.NewTimestamp(t)
	return &ts
}

// indentJSON returns the document with whitespace, which is not canonical.
func indentJSON(canonical []byte) []byte {
	var v any
	must(json.Unmarshal(canonical, &v))
	out, err := json.MarshalIndent(v, "", "  ")
	must(err)
	return out
}

// ---- device chain ----

type deviceStateJSON struct {
	UserID   string             `json:"userId"`
	Length   uint64             `json:"length"`
	HeadHash string             `json:"headHash"`
	Keys     []policy.SignerRef `json:"keys"`
}

type deviceStepJSON struct {
	Name     string          `json:"name"`
	Envelope policy.Envelope `json:"envelope"`
	Expect   expectJSON      `json:"expect"`
}

type deviceCase struct {
	Name     string           `json:"name"`
	Now      string           `json:"now"`
	Verifier verifierJSON     `json:"verifier"`
	Initial  deviceStateJSON  `json:"initial"`
	Steps    []deviceStepJSON `json:"steps"`
}

type deviceFile struct {
	Format string       `json:"format"`
	Suite  string       `json:"suite"`
	Cases  []deviceCase `json:"cases"`
}

func deviceCases() []deviceCase {
	cli := ed25519Key("device CLI laptop")
	passkey := es256Passkey("device passkey ES256")
	passkeyEd := eddsaPasskey("device passkey EdDSA")

	root := devicePayload(userA, 0, "", cli.ref("laptop"), noiseKeyB64("laptop"), "laptop")
	rootHash := policy.HashBase64URL(root)
	add := devicePayload(userA, 1, rootHash, passkey.ref("passkey"), "", "passkey")
	addHash := policy.HashBase64URL(add)
	addEd := devicePayload(userA, 2, addHash, passkeyEd.ref("passkey ed"), "", "passkey ed")

	empty := deviceStateJSON{UserID: userA, Length: 0, HeadHash: "", Keys: []policy.SignerRef{}}
	afterRoot := deviceStateJSON{UserID: userA, Length: 1, HeadHash: rootHash, Keys: []policy.SignerRef{cli.ref("laptop")}}
	afterAdd := deviceStateJSON{UserID: userA, Length: 2, HeadHash: addHash, Keys: []policy.SignerRef{cli.ref("laptop"), passkey.ref("passkey")}}

	cases := []deviceCase{
		{
			Name: "chain: self-signed CLI root with noiseKey, passkey added by CLI, EdDSA passkey added by ES256 passkey",
			Now:  nowString(), Verifier: verifier(), Initial: empty,
			Steps: []deviceStepJSON{
				{Name: "root by CLI key", Envelope: policy.NewEnvelope(root, cli.signEd(root)), Expect: expectJSON{Accept: true, Version: 1, HeadHash: rootHash}},
			},
		},
		{
			Name: "chain: passkey added, signed by CLI key",
			Now:  nowString(), Verifier: verifier(), Initial: afterRoot,
			Steps: []deviceStepJSON{
				{Name: "link 1 by CLI", Envelope: policy.NewEnvelope(add, cli.signEd(add)), Expect: expectJSON{Accept: true, Version: 2, HeadHash: addHash}},
			},
		},
		{
			Name: "chain: EdDSA passkey added, signed by ES256 passkey with UV",
			Now:  nowString(), Verifier: verifier(), Initial: afterAdd,
			Steps: []deviceStepJSON{
				{Name: "link 2 by passkey", Envelope: policy.NewEnvelope(addEd, passkey.assert(addEd, assertionOpts{})), Expect: expectJSON{Accept: true, Version: 3, HeadHash: policy.HashBase64URL(addEd)}},
			},
		},
		{
			Name: "negative: root must be a CLI key, not a passkey",
			Now:  nowString(), Verifier: verifier(), Initial: empty,
			Steps: []deviceStepJSON{
				{Name: "passkey root", Envelope: func() policy.Envelope {
					r := devicePayload(userA, 0, "", passkey.ref("passkey"), "", "passkey root")
					return policy.NewEnvelope(r, passkey.assert(r, assertionOpts{}))
				}(), Expect: expectJSON{Reject: "device_key_kind_unsupported"}},
			},
		},
		{
			Name: "negative: CLI link without noiseKey",
			Now:  nowString(), Verifier: verifier(), Initial: afterRoot,
			Steps: []deviceStepJSON{
				{Name: "no noise key", Envelope: func() policy.Envelope {
					fresh := ed25519Key("device CLI without noise")
					bad := devicePayload(userA, 1, rootHash, fresh.ref("no noise"), "", "no noise")
					return policy.NewEnvelope(bad, cli.signEd(bad))
				}(), Expect: expectJSON{Reject: "document_invalid"}},
			},
		},
		{
			Name: "negative: wrong prevHash",
			Now:  nowString(), Verifier: verifier(), Initial: afterRoot,
			Steps: []deviceStepJSON{
				{Name: "bad prev", Envelope: func() policy.Envelope {
					bad := devicePayload(userA, 1, policy.EncodeBase64URL(label("nope")), passkey.ref("passkey"), "", "passkey")
					return policy.NewEnvelope(bad, cli.signEd(bad))
				}(), Expect: expectJSON{Reject: "device_prev_hash_mismatch"}},
			},
		},
		{
			Name: "negative: signer is not a chain key",
			Now:  nowString(), Verifier: verifier(), Initial: afterRoot,
			Steps: []deviceStepJSON{
				{Name: "outsider signs", Envelope: func() policy.Envelope {
					stranger := ed25519Key("device outsider")
					return policy.NewEnvelope(add, stranger.signEd(add))
				}(), Expect: expectJSON{Reject: "signer_not_in_previous_set"}},
			},
		},
		{
			Name: "negative: the same key added twice",
			Now:  nowString(), Verifier: verifier(), Initial: afterRoot,
			Steps: []deviceStepJSON{
				{Name: "duplicate CLI key", Envelope: func() policy.Envelope {
					dup := devicePayload(userA, 1, rootHash, cli.ref("laptop again"), noiseKeyB64("laptop again"), "again")
					return policy.NewEnvelope(dup, cli.signEd(dup))
				}(), Expect: expectJSON{Reject: "device_key_duplicate"}},
			},
		},
	}
	// MACHINE links (PROTOCOL.md 12.2): the machine key joins the chain, but it never signs for it.
	machine := ed25519Key("device machine key")
	machineLink := machineLinkPayload(userA, 2, addHash, machine.ref("machine"), noiseKeyB64("machine"), "machine")
	machineLinkHash := policy.HashBase64URL(machineLink)
	cases = append(cases,
		deviceCase{
			Name: "machine link: a MACHINE key is added by a CLI key, then cannot sign a device link",
			Now:  nowString(), Verifier: verifier(), Initial: afterAdd,
			Steps: []deviceStepJSON{
				{Name: "machine link by CLI key", Envelope: policy.NewEnvelope(machineLink, cli.signEd(machineLink)), Expect: expectJSON{Accept: true, Version: 3, HeadHash: machineLinkHash}},
				{Name: "device link signed by the machine key", Envelope: func() policy.Envelope {
					bad := devicePayload(userA, 3, machineLinkHash, ed25519Key("device after machine").ref("after"), noiseKeyB64("after"), "after")
					return policy.NewEnvelope(bad, machine.signEd(bad))
				}(), Expect: expectJSON{Reject: "signer_not_in_previous_set"}},
			},
		},
		deviceCase{
			Name: "negative: MACHINE link as the chain root",
			Now:  nowString(), Verifier: verifier(), Initial: empty,
			Steps: []deviceStepJSON{
				{Name: "machine root", Envelope: func() policy.Envelope {
					r := machineLinkPayload(userA, 0, "", machine.ref("machine"), noiseKeyB64("machine"), "machine root")
					return policy.NewEnvelope(r, machine.signEd(r))
				}(), Expect: expectJSON{Reject: "machine_link_invalid"}},
			},
		},
		deviceCase{
			Name: "negative: MACHINE link without noiseKey",
			Now:  nowString(), Verifier: verifier(), Initial: afterRoot,
			Steps: []deviceStepJSON{
				{Name: "machine without noise", Envelope: func() policy.Envelope {
					bad := machineLinkPayload(userA, 1, rootHash, machine.ref("machine"), "", "machine")
					return policy.NewEnvelope(bad, cli.signEd(bad))
				}(), Expect: expectJSON{Reject: "document_invalid"}},
			},
		},
		deviceCase{
			Name: "negative: unknown link kind",
			Now:  nowString(), Verifier: verifier(), Initial: afterRoot,
			Steps: []deviceStepJSON{
				{Name: "kind MOBILE", Envelope: func() policy.Envelope {
					bad := bytes.Replace(devicePayload(userA, 1, rootHash, passkey.ref("passkey"), "", "passkey"), []byte(`"label"`), []byte(`"kind":"MOBILE","label"`), 1)
					bad = mustJSONCanonical(bad)
					return policy.NewEnvelope(bad, cli.signEd(bad))
				}(), Expect: expectJSON{Reject: "document_invalid"}},
			},
		},
	)
	return cases
}

// mustJSONCanonical returns the canonical form of a JSON object (used after editing a payload).
func mustJSONCanonical(raw []byte) []byte {
	out, err := jcs.Canonicalize(raw)
	must(err)
	return out
}

// ---- single-signer documents ----

type singleCase struct {
	Name     string           `json:"name"`
	Type     string           `json:"type"`
	Now      string           `json:"now"`
	Verifier verifierJSON     `json:"verifier"`
	Signer   policy.SignerRef `json:"signer"`
	Envelope policy.Envelope  `json:"envelope"`
	Expect   expectJSON       `json:"expect"`
}

type singleFile struct {
	Format string       `json:"format"`
	Suite  string       `json:"suite"`
	Cases  []singleCase `json:"cases"`
}

func singleCases() []singleCase {
	cli := ed25519Key("device CLI laptop")
	machineKey := ed25519Key("machine key")
	expiresJoin := issuedAt.Add(24 * time.Hour)

	tokenHash := policy.TokenHashOf([]byte("hsulab-connect test vector join secret"))
	adminSigners := []policy.SignerChain{{UserID: userA, RootKeyID: cli.pin.ID}, {UserID: userB, RootKeyID: ed25519Key("admin B root").pin.ID}}
	join := mustJSON(policy.JoinToken{
		Type: policy.TypeLabJoin, TokenID: vectorJoinRecord, IssuedBy: userA, Kind: "LAB", MaxUses: 5,
		IssuedAt: policy.NewTimestamp(issuedAt), ExpiresAt: policy.NewTimestamp(expiresJoin), TokenHash: tokenHash, Signers: adminSigners,
	})
	joinExpired := mustJSON(policy.JoinToken{
		Type: policy.TypeLabJoin, TokenID: vectorJoinRecord, IssuedBy: userA, Kind: "LAB", MaxUses: 5,
		IssuedAt: policy.NewTimestamp(issuedAt.Add(-48 * time.Hour)), ExpiresAt: policy.NewTimestamp(issuedAt.Add(-24 * time.Hour)), TokenHash: tokenHash, Signers: adminSigners,
	})
	joinTooLong := mustJSON(policy.JoinToken{
		Type: policy.TypeLabJoin, TokenID: vectorJoinRecord, IssuedBy: userA, Kind: "LAB", MaxUses: 5,
		IssuedAt: policy.NewTimestamp(issuedAt), ExpiresAt: policy.NewTimestamp(issuedAt.Add(30 * 24 * time.Hour)), TokenHash: tokenHash, Signers: adminSigners,
	})
	joinNoSigners := mustJSON(policy.JoinToken{
		Type: policy.TypeLabJoin, TokenID: vectorJoinRecord, IssuedBy: userA, Kind: "LAB", MaxUses: 5,
		IssuedAt: policy.NewTimestamp(issuedAt), ExpiresAt: policy.NewTimestamp(expiresJoin), TokenHash: tokenHash, Signers: []policy.SignerChain{},
	})

	notice := mustJSON(policy.GrantNotice{
		Type: policy.TypeGrantNotice, MachineID: machineID, GrantID: grantOne, PolicyVersion: 1,
		Grantee: policy.Grantee{Type: "user", ID: userB, ChainRootKeyID: ed25519Key("device B root").pin.ID}, Permissions: []string{"FORWARD"},
		IssuedAt: policy.NewTimestamp(issuedAt), ExpiresAt: tsPtr(grantUntil),
	})

	hostKey := sshEd25519(machineKey.pin.Public)
	hostKeys := mustJSON(policy.HostKeys{
		Type: policy.TypeHostKeys, MachineID: machineID, IssuedAt: policy.NewTimestamp(issuedAt),
		HostKeys: []policy.HostKeyEntry{{Algorithm: "ssh-ed25519", PublicKey: hostKey}},
	})

	return []singleCase{
		{
			Name: "join token signed by CLI device key", Type: "join-token", Now: nowString(), Verifier: verifier(),
			Signer: cli.ref("laptop"), Envelope: policy.NewEnvelope(join, cli.signEd(join)), Expect: expectJSON{Accept: true},
		},
		{
			Name: "join token: expired", Type: "join-token", Now: nowString(), Verifier: verifier(),
			Signer: cli.ref("laptop"), Envelope: policy.NewEnvelope(joinExpired, cli.signEd(joinExpired)), Expect: expectJSON{Reject: "join_token_invalid"},
		},
		{
			Name: "join token: no signers", Type: "join-token", Now: nowString(), Verifier: verifier(),
			Signer: cli.ref("laptop"), Envelope: policy.NewEnvelope(joinNoSigners, cli.signEd(joinNoSigners)), Expect: expectJSON{Reject: "join_token_invalid"},
		},
		{
			Name: "join token: lifetime above 7 days", Type: "join-token", Now: nowString(), Verifier: verifier(),
			Signer: cli.ref("laptop"), Envelope: policy.NewEnvelope(joinTooLong, cli.signEd(joinTooLong)), Expect: expectJSON{Reject: "join_token_invalid"},
		},
		{
			Name: "grant notice signed by machine key", Type: "grant-notice", Now: nowString(), Verifier: verifier(),
			Signer: machineKey.ref("machine"), Envelope: policy.NewEnvelope(notice, machineKey.signEd(notice)), Expect: expectJSON{Accept: true},
		},
		{
			Name: "grant notice signed by another key", Type: "grant-notice", Now: nowString(), Verifier: verifier(),
			Signer: machineKey.ref("machine"), Envelope: policy.NewEnvelope(notice, cli.signEd(notice)), Expect: expectJSON{Reject: "signer_not_in_previous_set"},
		},
		{
			Name: "host keys signed by machine key", Type: "host-keys", Now: nowString(), Verifier: verifier(),
			Signer: machineKey.ref("machine"), Envelope: policy.NewEnvelope(hostKeys, machineKey.signEd(hostKeys)), Expect: expectJSON{Accept: true},
		},
	}
}

// sshEd25519 encodes an Ed25519 public key in OpenSSH wire format.
func sshEd25519(public []byte) string {
	var wire []byte
	appendString := func(b []byte) {
		// Lengths here are fixed test constants (at most 32 bytes), so the conversion cannot overflow.
		wire = binary.BigEndian.AppendUint32(wire, uint32(len(b))) //nolint:gosec // G115: test constants only
		wire = append(wire, b...)
	}
	appendString([]byte("ssh-ed25519"))
	appendString(public)
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(wire)
}

// ---- JCS ----

type jcsCase struct {
	Name      string `json:"name"`
	Input     string `json:"input"`
	Canonical string `json:"canonical"`
}

type jcsReject struct {
	Name  string `json:"name"`
	Input string `json:"input"`
}

type jcsFile struct {
	Format  string      `json:"format"`
	Suite   string      `json:"suite"`
	Cases   []jcsCase   `json:"cases"`
	Rejects []jcsReject `json:"rejects"`
}

func jcsVectors() jcsFile {
	return jcsFile{
		Format: formatName,
		Suite:  "jcs",
		Cases: []jcsCase{
			{Name: "sorts keys and strips whitespace", Input: `{ "b": 1, "a": [true, null] }`, Canonical: `{"a":[true,null],"b":1}`},
			{Name: "negative zero normalizes to zero", Input: `[-0, 0]`, Canonical: `[0,0]`},
			{Name: "solidus is not escaped", Input: `"a\/b"`, Canonical: `"a/b"`},
			{Name: "control characters use lowercase \\u escapes", Input: `"\u0001\u001f"`, Canonical: `"\u0001\u001f"`},
			{
				Name: "utf16 key order (RFC 8785 section 3.2.3)", Input: `{"\u20ac":1,"\r":2,"\ud83d\ude00":3,"1":4}`,
				Canonical: "{\"\\r\":2,\"1\":4,\"\u20ac\":1,\"\U0001F600\":3}",
			},
		},
		Rejects: []jcsReject{
			{Name: "fraction", Input: `{"a":1.5}`},
			{Name: "exponent", Input: `{"a":1e3}`},
			{Name: "above 2^53-1", Input: `[9007199254740992]`},
			{Name: "duplicate key", Input: `{"a":1,"a":2}`},
			{Name: "trailing data", Input: `{} {}`},
		},
	}
}

// wordlistFile is the suite "wordlist" (PROTOCOL.md 12.2, D13; encoding fixed by 12.1 T-A).
// Each case lists the input bytes (base64url), SHA-256 of the input, the six base-1296 digits of
// SHA-256 read as a big-endian integer mod 1296^6 (most significant first) and the six words.
type wordlistFile struct {
	Format string         `json:"format"`
	Suite  string         `json:"suite"`
	Cases  []wordlistCase `json:"cases"`
}

type wordlistCase struct {
	Name    string   `json:"name"`
	Input   string   `json:"input"`
	SHA256  string   `json:"sha256"`
	Indexes []int    `json:"indexes"`
	Words   []string `json:"words"`
}

// wordlistDigits computes the fingerprint digits independently of pkg/wordlist: the digest as a
// big-endian integer, reduced mod 1296^6, written in base 1296 with the most significant digit first.
func wordlistDigits(digest []byte) []int {
	n := new(big.Int).SetBytes(digest)
	base := big.NewInt(wordlist.Count)
	n.Mod(n, new(big.Int).Exp(base, big.NewInt(6), nil))
	idx := make([]int, 6)
	for i := 5; i >= 0; i-- {
		q, r := new(big.Int), new(big.Int)
		q.DivMod(n, base, r)
		idx[i] = int(r.Int64())
		n = q
	}
	return idx
}

func wordlistVectors() wordlistFile {
	inputs := []struct {
		name string
		data []byte
	}{
		{"empty input", []byte{}},
		{"ascii text", []byte("hsulab")},
		{"all zero bytes", make([]byte, 32)},
		{"sha256 of label", label("wordlist fingerprint")},
		{"grant object (JCS)", grantFingerprintInput()},
	}
	out := wordlistFile{Format: formatName, Suite: "wordlist"}
	for _, in := range inputs {
		sum := sha256.Sum256(in.data)
		idx := wordlistDigits(sum[:])
		out.Cases = append(out.Cases, wordlistCase{
			Name:    in.name,
			Input:   policy.EncodeBase64URL(in.data),
			SHA256:  hex.EncodeToString(sum[:]),
			Indexes: idx,
			Words:   wordlist.Fingerprint(in.data),
		})
	}
	return out
}

// grantFingerprintInput is the JCS bytes of a grant object as it appears in a signed policy. The
// grant fingerprint (12.1 T-A) is the wordlist fingerprint of these bytes.
func grantFingerprintInput() []byte {
	data, err := jcs.Marshal(map[string]any{
		"id":          "0b6f1e7e-2d4a-4c1b-9f3e-5a7c9d8e1f20",
		"grantee":     map[string]any{"type": "user", "id": userA, "chainRootKeyId": "sha256:" + hex.EncodeToString(make([]byte, 32))},
		"permissions": []string{"VIEW", "SSH"},
		"sshAccounts": []string{"alice"},
		"expiresAt":   "2027-01-01T00:00:00Z",
	})
	if err != nil {
		log.Fatal(err)
	}
	return data
}

// ---- account removal (hsulab.account-removal/1) ----

type accountRemovalFile struct {
	Format string               `json:"format"`
	Suite  string               `json:"suite"`
	Cases  []accountRemovalCase `json:"cases"`
}

// accountRemovalCase is one removal document checked against a machine state.
type accountRemovalCase struct {
	Name     string          `json:"name"`
	Now      string          `json:"now"`
	Verifier verifierJSON    `json:"verifier"`
	Initial  stateJSON       `json:"initial"`
	Envelope policy.Envelope `json:"envelope"`
	Expect   expectJSON      `json:"expect"`
}

func accountRemovalVectors() accountRemovalFile {
	userA := newUserChain(userA, ed25519Key("device A root"), "A root")
	a2 := ed25519Key("device A2")
	userA.add(userA.root, a2, "A2")
	chainA := proof(userA.links...)
	machine := machineKey().pin.ID
	state := stateJSON{
		MachineID: machineID, OwnerUserID: ownerUser, MachineKeyID: machine, Version: 1,
		HeadHash: policy.EncodeBase64URL(label("head v1")), Signers: []policy.SignerChain{userA.pin()},
		RevokedGrantIDs: []string{}, RevokedDeviceKeys: []revokedKeyJSON{},
	}
	at := policy.NewTimestamp
	doc := func(d policy.AccountRemoval) []byte {
		out, err := jcs.Marshal(d)
		must(err)
		return out
	}
	base := func(accounts ...policy.AccountRemoved) policy.AccountRemoval {
		return policy.AccountRemoval{Type: policy.TypeAccountRemoval, RemovalID: removalID, MachineID: machineID, Accounts: accounts, IssuedAt: at(now.Add(-2 * time.Minute))}
	}
	alice := policy.AccountRemoved{Username: "alice", RemoveHome: true}
	bob := policy.AccountRemoved{Username: "bob", RemoveHome: false}
	signedBy := func(payload []byte, k keyPair, chains []policy.ChainProof) policy.Envelope {
		return policy.Envelope{Payload: policy.EncodeBase64URL(payload), Signatures: []policy.Signature{k.sign(payload)}, Chains: chains}
	}
	stranger := ed25519Key("removal outsider")
	stale := base(alice)
	stale.IssuedAt = at(now.Add(-25 * time.Hour))
	future := base(alice)
	future.IssuedAt = at(now.Add(10 * time.Minute))
	wrongMachine := base(alice)
	wrongMachine.MachineID = "11111111-2222-4333-8444-555555555599"
	wrongType := base(alice)
	wrongType.Type = policy.TypeGrantNotice
	dupes := base(alice, alice)
	badName := base(policy.AccountRemoved{Username: "Root", RemoveHome: true})
	empty := base()
	badID := base(alice)
	badID.RemovalID = "not-a-uuid"

	cases := []accountRemovalCase{
		{
			Name: "accepted: account removal signed by a device of a pinned chain", Now: nowString(), Verifier: verifier(), Initial: state,
			Envelope: signedBy(doc(base(alice, bob)), a2, chainA), Expect: expectJSON{Accept: true},
		},
		{
			Name: "rejected: signer chain is not pinned", Now: nowString(), Verifier: verifier(), Initial: state,
			Envelope: policy.Envelope{Payload: policy.EncodeBase64URL(doc(base(alice))), Signatures: []policy.Signature{stranger.sign(doc(base(alice)))}}, Expect: expectJSON{Reject: "signer_not_in_previous_set"},
		},
		{
			Name: "rejected: issuedAt older than the freshness window", Now: nowString(), Verifier: verifier(), Initial: state,
			Envelope: signedBy(doc(stale), a2, chainA), Expect: expectJSON{Reject: "account_removal_stale"},
		},
		{
			Name: "rejected: issuedAt ahead of the clock", Now: nowString(), Verifier: verifier(), Initial: state,
			Envelope: signedBy(doc(future), a2, chainA), Expect: expectJSON{Reject: "issued_in_future"},
		},
		{
			Name: "rejected: another machine", Now: nowString(), Verifier: verifier(), Initial: state,
			Envelope: signedBy(doc(wrongMachine), a2, chainA), Expect: expectJSON{Reject: "document_machine_mismatch"},
		},
		{
			Name: "rejected: wrong type", Now: nowString(), Verifier: verifier(), Initial: state,
			Envelope: signedBy(doc(wrongType), a2, chainA), Expect: expectJSON{Reject: "document_type_mismatch"},
		},
		{
			Name: "rejected: duplicate account", Now: nowString(), Verifier: verifier(), Initial: state,
			Envelope: signedBy(doc(dupes), a2, chainA), Expect: expectJSON{Reject: "account_removal_invalid"},
		},
		{
			Name: "rejected: uppercase account name", Now: nowString(), Verifier: verifier(), Initial: state,
			Envelope: signedBy(doc(badName), a2, chainA), Expect: expectJSON{Reject: "account_removal_invalid"},
		},
		{
			Name: "rejected: no accounts", Now: nowString(), Verifier: verifier(), Initial: state,
			Envelope: signedBy(doc(empty), a2, chainA), Expect: expectJSON{Reject: "account_removal_invalid"},
		},
		{
			Name: "rejected: removalId is not a UUID", Now: nowString(), Verifier: verifier(), Initial: state,
			Envelope: signedBy(doc(badID), a2, chainA), Expect: expectJSON{Reject: "account_removal_invalid"},
		},
	}
	return accountRemovalFile{Format: formatName, Suite: "account-removal", Cases: cases}
}

// ---- portal key pin (hsulab.portal-key-pin/1) ----

type portalKeyPinFile struct {
	Format string          `json:"format"`
	Suite  string          `json:"suite"`
	Cases  []portalPinCase `json:"cases"`
}

// portalPinCase is one pin document checked against a machine state.
type portalPinCase struct {
	Name     string          `json:"name"`
	Now      string          `json:"now"`
	Verifier verifierJSON    `json:"verifier"`
	Initial  stateJSON       `json:"initial"`
	Envelope policy.Envelope `json:"envelope"`
	Expect   expectJSON      `json:"expect"`
}

func portalKeyPinVectors() portalKeyPinFile {
	userA := newUserChain(userA, ed25519Key("device A root"), "A root")
	a2 := ed25519Key("device A2")
	userA.add(userA.root, a2, "A2")
	chainA := proof(userA.links...)
	machine := machineKey().pin.ID
	state := stateJSON{
		MachineID: machineID, OwnerUserID: ownerUser, MachineKeyID: machine, Version: 1,
		HeadHash: policy.EncodeBase64URL(label("head v1")), Signers: []policy.SignerChain{userA.pin()},
		RevokedGrantIDs: []string{}, RevokedDeviceKeys: []revokedKeyJSON{},
	}
	at := policy.NewTimestamp
	doc := func(d policy.PortalKeyPin) []byte {
		out, err := jcs.Marshal(d)
		must(err)
		return out
	}
	kidA := "sha256:" + strings.Repeat("a", 64)
	kidB := "sha256:" + strings.Repeat("b", 64)
	base := func(kids ...string) policy.PortalKeyPin {
		return policy.PortalKeyPin{Type: policy.TypePortalKeyPin, Kids: kids, IssuedAt: at(now.Add(-2 * time.Minute))}
	}
	signedBy := func(payload []byte, k keyPair, chains []policy.ChainProof) policy.Envelope {
		return policy.Envelope{Payload: policy.EncodeBase64URL(payload), Signatures: []policy.Signature{k.sign(payload)}, Chains: chains}
	}
	stranger := ed25519Key("portal pin outsider")
	future := base(kidA)
	future.IssuedAt = at(now.Add(10 * time.Minute))
	wrongType := base(kidA)
	wrongType.Type = policy.TypeAccountRemoval
	empty := base()
	badKid := base("sha256:XYZ")
	dupes := base(kidA, kidA)

	cases := []portalPinCase{
		{
			Name: "accepted: pin signed by a device of a pinned chain", Now: nowString(), Verifier: verifier(), Initial: state,
			Envelope: signedBy(doc(base(kidA, kidB)), a2, chainA), Expect: expectJSON{Accept: true},
		},
		{
			Name: "rejected: signer chain is not pinned", Now: nowString(), Verifier: verifier(), Initial: state,
			Envelope: policy.Envelope{Payload: policy.EncodeBase64URL(doc(base(kidA))), Signatures: []policy.Signature{stranger.sign(doc(base(kidA)))}}, Expect: expectJSON{Reject: "signer_not_in_previous_set"},
		},
		{
			Name: "rejected: issuedAt ahead of the clock", Now: nowString(), Verifier: verifier(), Initial: state,
			Envelope: signedBy(doc(future), a2, chainA), Expect: expectJSON{Reject: "issued_in_future"},
		},
		{
			Name: "rejected: wrong type", Now: nowString(), Verifier: verifier(), Initial: state,
			Envelope: signedBy(doc(wrongType), a2, chainA), Expect: expectJSON{Reject: "document_type_mismatch"},
		},
		{
			Name: "rejected: no kids", Now: nowString(), Verifier: verifier(), Initial: state,
			Envelope: signedBy(doc(empty), a2, chainA), Expect: expectJSON{Reject: "portal_key_pin_invalid"},
		},
		{
			Name: "rejected: malformed kid", Now: nowString(), Verifier: verifier(), Initial: state,
			Envelope: signedBy(doc(badKid), a2, chainA), Expect: expectJSON{Reject: "portal_key_pin_invalid"},
		},
		{
			Name: "rejected: duplicate kid", Now: nowString(), Verifier: verifier(), Initial: state,
			Envelope: signedBy(doc(dupes), a2, chainA), Expect: expectJSON{Reject: "portal_key_pin_invalid"},
		},
	}
	return portalKeyPinFile{Format: formatName, Suite: "portal-key-pin", Cases: cases}
}

func mustJSON(v any) []byte {
	out, err := jcs.Marshal(v)
	must(err)
	return out
}

func write(dir, name string, v any) {
	data, err := json.MarshalIndent(v, "", "  ")
	must(err)
	data = append(data, '\n')
	path := filepath.Join(dir, name)
	must(os.WriteFile(path, data, 0o600)) //nolint:gosec // G703: the output directory is a developer-supplied argument
	fmt.Println("wrote", path)
}

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: genvectors <output-dir>")
	}
	dir := os.Args[1]
	must(os.MkdirAll(dir, 0o750)) //nolint:gosec // G703: the output directory is a developer-supplied argument

	write(dir, "jcs.json", jcsVectors())

	write(dir, "wordlist.json", wordlistVectors())

	chain := policyFile{Format: formatName, Suite: "machine-policy", Cases: policyChainCases()}
	write(dir, "policy-chain.json", chain)

	write(dir, "device-chain.json", deviceFile{Format: formatName, Suite: "device-chain", Cases: deviceCases()})

	write(dir, "single-signer.json", singleFile{Format: formatName, Suite: "single-signer", Cases: singleCases()})

	write(dir, "account-removal.json", accountRemovalVectors())

	write(dir, "portal-key-pin.json", portalKeyPinVectors())

	write(dir, "passkey-root.json", passkeyRootVectors())

	write(dir, "enrollment-approval.json", approvalVectors())
}
