package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

// actionClaims is the content of a one-time deny token (D4). It is signed by Connect with the
// action token key and stored (its jti only) so that it works once.
type actionClaims struct {
	JTI       string `json:"jti"`
	RequestID string `json:"rid"`
	Recipient string `json:"sub"`
	Action    string `json:"act"`
	Expires   int64  `json:"exp"`
}

var errActionToken = errors.New("action token rejected")

// issueActionToken creates a deny token for one recipient of an access request. Its validity ends
// when the request expires, and it is recorded so that it can be consumed once.
func (s *Server) issueActionToken(reqID, recipient uuid.UUID, expires time.Time) (string, string, error) {
	jti, err := newToken(18)
	if err != nil {
		return "", "", err
	}
	claims := actionClaims{JTI: jti, RequestID: reqID.String(), Recipient: recipient.String(), Action: "deny", Expires: expires.Unix()}
	raw, err := json.Marshal(claims)
	if err != nil {
		return "", "", err
	}
	body := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, s.cfg.ActionTokenKey)
	mac.Write([]byte(body))
	return body + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), jti, nil
}

// parseActionToken checks the signature and expiry of a deny token. Single use is enforced in the
// database when the token is consumed.
func (s *Server) parseActionToken(token string, now time.Time) (actionClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return actionClaims{}, errActionToken
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return actionClaims{}, errActionToken
	}
	mac := hmac.New(sha256.New, s.cfg.ActionTokenKey)
	mac.Write([]byte(parts[0]))
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return actionClaims{}, errActionToken
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return actionClaims{}, errActionToken
	}
	var c actionClaims
	if err := json.Unmarshal(raw, &c); err != nil || c.Action != "deny" || c.JTI == "" {
		return actionClaims{}, errActionToken
	}
	if now.Unix() >= c.Expires {
		return actionClaims{}, errActionToken
	}
	return c, nil
}
