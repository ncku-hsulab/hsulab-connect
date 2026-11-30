package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// MaxClockSkew is the tolerance between the verifier's clock and the relay time. Beyond it the
// daemon fails closed: it authorizes nothing until its clock is corrected (design doc section 8.1).
const MaxClockSkew = 5 * time.Minute

// timestampLayout is the only timestamp form in signed documents: UTC, whole seconds.
// Fixed formatting keeps canonical bytes identical across implementations.
const timestampLayout = "2006-01-02T15:04:05Z"

// Timestamp is a UTC instant serialized as YYYY-MM-DDTHH:MM:SSZ.
type Timestamp struct {
	time.Time
}

// NewTimestamp truncates t to whole seconds in UTC.
func NewTimestamp(t time.Time) Timestamp {
	return Timestamp{Time: t.UTC().Truncate(time.Second)}
}

// MarshalJSON implements json.Marshaler.
func (t Timestamp) MarshalJSON() ([]byte, error) {
	if t.IsZero() {
		return nil, errors.New("zero timestamp")
	}
	if !t.Equal(t.Truncate(time.Second)) {
		return nil, errors.New("timestamp has sub-second precision")
	}
	return json.Marshal(t.UTC().Format(timestampLayout))
}

// UnmarshalJSON implements json.Unmarshaler and rejects any other form.
func (t *Timestamp) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	parsed, err := time.Parse(timestampLayout, s)
	// time.Parse also accepts fractional seconds, so require an exact round trip.
	if err != nil || parsed.UTC().Format(timestampLayout) != s {
		return fmt.Errorf("timestamp %q is not YYYY-MM-DDTHH:MM:SSZ", s)
	}
	t.Time = parsed.UTC()
	return nil
}

// CheckClockSkew fails closed when the verifier's clock is more than MaxClockSkew away from the
// relay time.
func CheckClockSkew(local, relay time.Time) error {
	d := local.Sub(relay)
	if d > MaxClockSkew || d < -MaxClockSkew {
		return fail(CodeClockSkew, "local clock differs from relay time by %s", d.Round(time.Second))
	}
	return nil
}

// GrantActive reports whether a grant with expiresAt (nil = permanent) is in force at now.
func GrantActive(expiresAt *Timestamp, now time.Time) bool {
	return expiresAt == nil || now.Before(expiresAt.Time)
}
