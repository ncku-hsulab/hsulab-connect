package relay

import (
	"encoding/binary"
	"errors"
	"io"

	"google.golang.org/protobuf/proto"
)

// maxFrameBytes bounds one length-prefixed protobuf frame (PROTOCOL.md section 8.3). Policy, revocation and roster frames
// carry signed envelopes with up to 8 chain proofs of 1024 links, so the bound matches the API body limit (16 MiB).
const maxFrameBytes = 16 << 20

// errFrameTooLarge is returned for frames above maxFrameBytes.
var errFrameTooLarge = errors.New("relay: frame exceeds 16 MiB")

// writeFrame writes one uint32 big-endian length followed by the protobuf bytes, in a single
// Write call so that frames never interleave on a shared stream.
func writeFrame(w io.Writer, m proto.Message) error {
	body, err := proto.Marshal(m)
	if err != nil {
		return err
	}
	if len(body) > maxFrameBytes {
		return errFrameTooLarge
	}
	buf := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(buf, uint32(len(body))) //nolint:gosec // bounded by maxFrameBytes above
	copy(buf[4:], body)
	_, err = w.Write(buf)
	return err
}

// readFrame reads one frame written by writeFrame into m.
func readFrame(r io.Reader, m proto.Message) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > maxFrameBytes {
		return errFrameTooLarge
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return err
	}
	return proto.Unmarshal(body, m)
}
