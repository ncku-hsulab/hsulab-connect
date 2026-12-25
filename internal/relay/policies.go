package relay

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// hsulabd accepts only the policy version after its own (policy_version_gap). The relay holds the newest version, and
// asks connect-api for the ones a machine missed while it was offline. carrier.policySent is the version the daemon has
// or was sent, so every version goes out once and in order, whether it comes from the feed or from the catch-up.

// policyVersionsMaxBytes bounds one GET /internal/policy-versions answer.
const policyVersionsMaxBytes = 32 << 20

// sendPolicy sends rec when it is the next version for c, and reports the last version c was sent.
func (c *carrier) sendPolicy(rec policyRec) uint64 {
	c.policyMu.Lock()
	defer c.policyMu.Unlock()
	if rec.version == c.policySent+1 && c.send(policyMessage(rec)) == nil {
		c.policySent = rec.version
	}
	return c.policySent
}

func policyMessage(rec policyRec) *controlv1.Envelope {
	return &controlv1.Envelope{Body: &controlv1.Envelope_Policy{Policy: &controlv1.Policy{Envelope: rec.envelope, FeedSeq: rec.feedSeq}}}
}

// sendNewestPolicy sends a version that the feed brought to a machine that is online.
func (r *Relay) sendNewestPolicy(machineID string) {
	c := r.hub.activeCarrier(machineID)
	if c == nil {
		return
	}
	// A machine that is behind gets the versions between first. That needs a request, so the feed does not wait for it.
	if pol, ok := r.dir.currentPolicy(machineID); ok && c.sendPolicy(pol) < pol.version {
		go r.sendPolicies(c)
	}
}

// sendPolicies sends every policy version that c's machine does not have, up to the newest.
func (r *Relay) sendPolicies(c *carrier) {
	for {
		pol, ok := r.dir.currentPolicy(c.machineID)
		if !ok {
			return
		}
		sent := c.sendPolicy(pol)
		if sent >= pol.version {
			return
		}
		missed, err := r.fetchPolicies(c.machineID, sent)
		if err != nil {
			r.log.Warn("missed policies not served", "code", "policy_versions_unavailable", "machine", c.machineID)
			return
		}
		last := sent
		for _, rec := range missed {
			// The newest version comes from the directory, which knows its feed position.
			if rec.version < pol.version {
				last = c.sendPolicy(rec)
			}
		}
		if last == sent {
			return // The next version is not stored, or the carrier is gone.
		}
	}
}

// fetchPolicies reads the versions after a version from connect-api, oldest first. They carry no feed position: the
// reductions still in force were accepted after them, so they clear none. Errors carry no body.
func (r *Relay) fetchPolicies(machineID string, after uint64) ([]policyRec, error) {
	ctx, cancel := context.WithTimeout(context.Background(), r.cfg.ProofTimeout)
	defer cancel()
	q := url.Values{"machine": {machineID}, "after": {strconv.FormatUint(after, 10)}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.cfg.FeedURL+"/internal/policy-versions?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := r.feedHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("policy versions status")
	}
	var doc struct {
		Versions []struct {
			Version  uint64 `json:"version"`
			Envelope string `json:"envelope"`
		} `json:"versions"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, policyVersionsMaxBytes)).Decode(&doc); err != nil {
		return nil, errors.New("policy versions body")
	}
	out := make([]policyRec, 0, len(doc.Versions))
	for _, v := range doc.Versions {
		rec, err := parsePolicy(machineID, []byte(v.Envelope))
		if err != nil || rec.version != v.Version {
			return nil, errors.New("policy version invalid")
		}
		out = append(out, rec)
	}
	return out, nil
}
