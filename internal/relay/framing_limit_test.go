package relay

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// portalKeysFrame is a control message whose serialized size is the bytes it carries plus a few bytes of framing.
func portalKeysFrame(n int) *controlv1.Envelope {
	return &controlv1.Envelope{Body: &controlv1.Envelope_PortalKeys{PortalKeys: &controlv1.PortalKeys{Jwks: make([]byte, n)}}}
}

// TestFrameLimitIsSixteenMiB: a policy, revocation or roster frame may carry up to maxFrameBytes (16 MiB). A frame above
// the bound is refused on write and, before its body is read, on read.
func TestFrameLimitIsSixteenMiB(t *testing.T) {
	if maxFrameBytes != 16<<20 {
		t.Fatalf("maxFrameBytes = %d, want 16 MiB", maxFrameBytes)
	}

	var buf bytes.Buffer
	if err := writeFrame(&buf, portalKeysFrame(maxFrameBytes-1024)); err != nil {
		t.Fatalf("frame under the limit refused: %v", err)
	}
	var back controlv1.Envelope
	if err := readFrame(&buf, &back); err != nil {
		t.Fatalf("frame under the limit not read back: %v", err)
	}

	var big bytes.Buffer
	if err := writeFrame(&big, portalKeysFrame(maxFrameBytes)); !errors.Is(err, errFrameTooLarge) {
		t.Fatalf("write above the limit: %v, want errFrameTooLarge", err)
	}
	if big.Len() != 0 {
		t.Fatalf("an oversized frame was partly written (%d bytes)", big.Len())
	}

	// A header announcing one byte above the bound: refused without reading a body (the stream holds none).
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], maxFrameBytes+1)
	var in controlv1.Envelope
	if err := readFrame(bytes.NewReader(hdr[:]), &in); !errors.Is(err, errFrameTooLarge) {
		t.Fatalf("read of an oversized header: %v, want errFrameTooLarge", err)
	}
}
