package relay

import (
	"crypto/ed25519"
	"encoding/json"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// Terminal keys (PROTOCOL.md 12.8). connect-api feeds every registered browser terminal key as a
// terminal_key item, and its revocation as a session_key change with the same user and key ID. The relay
// keeps the public half to check BrowserHello signatures; it never verifies the terminal document
// itself (the target does).

// kindTerminalKey is the feed kind of a registered terminal key.
const kindTerminalKey = "terminal_key"

// terminalKeyRec is one terminal key as the relay needs it.
type terminalKeyRec struct {
	keyID     string
	userID    string
	machineID string
	pub       ed25519.PublicKey
	// openUntil ends the window for new streams; expiresAt ends every stream of the key.
	openUntil time.Time
	expiresAt time.Time
}

// applyTerminalKey stores a terminal key. An item that does not parse is dropped and counted; a key
// that already expired is not stored.
func (r *Relay) applyTerminalKey(head feedHead, raw []byte) []func() {
	var p struct {
		UserID    string `json:"userId"`
		KeyID     string `json:"keyId"`
		PublicKey string `json:"publicKey"`
		NoiseKey  string `json:"noiseKey"`
		OpenUntil string `json:"openUntil"`
		ExpiresAt string `json:"expiresAt"`
	}
	if json.Unmarshal(raw, &p) != nil {
		r.rejectTerminalKey(head)
		return nil
	}
	pub, err := policy.DecodeBase64URL(p.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize || policy.KeyIDFor(pub) != p.KeyID {
		r.rejectTerminalKey(head)
		return nil
	}
	noiseKey, err := policy.DecodeBase64URL(p.NoiseKey)
	if err != nil || len(noiseKey) != 32 {
		r.rejectTerminalKey(head)
		return nil
	}
	openUntil, err1 := time.Parse(time.RFC3339, p.OpenUntil)
	expiresAt, err2 := time.Parse(time.RFC3339, p.ExpiresAt)
	if err1 != nil || err2 != nil || p.UserID == "" || head.MachineID == "" {
		r.rejectTerminalKey(head)
		return nil
	}
	now := time.Now()
	if !now.Before(expiresAt) {
		return nil
	}
	r.dir.setTerminalKey(terminalKeyRec{
		keyID: p.KeyID, userID: p.UserID, machineID: head.MachineID, pub: pub,
		openUntil: openUntil, expiresAt: expiresAt,
	}, now)
	return nil
}

func (r *Relay) rejectTerminalKey(head feedHead) {
	r.log.Warn("terminal key item rejected", "seq", head.Seq, "code", "terminal_key_invalid")
	r.itemError(head.Kind, "terminal_key_invalid")
}

// setTerminalKey stores a terminal key and drops the expired ones, so the map holds live keys only.
func (d *directory) setTerminalKey(rec terminalKeyRec, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for id, k := range d.terminalKeys {
		if !now.Before(k.expiresAt) {
			delete(d.terminalKeys, id)
		}
	}
	d.terminalKeys[rec.keyID] = rec
}

// terminalKey returns a terminal key that is known and not revoked. An expired key is still returned
// once, so that the caller can say it expired, and is then dropped.
func (d *directory) terminalKey(keyID string, now time.Time) (terminalKeyRec, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	rec, ok := d.terminalKeys[keyID]
	if !ok || d.revokedKeys[memberKey{rec.userID, keyID}] {
		return terminalKeyRec{}, false
	}
	if !now.Before(rec.expiresAt) {
		delete(d.terminalKeys, keyID)
	}
	return rec, true
}

// userDisabled reports whether a user was disabled.
func (d *directory) userDisabled(userID string) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.disabledUsers[userID]
}
