package relay

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"

	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/clientstream"
)

// maxFrameBytes bounds one length-prefixed protobuf frame (PROTOCOL.md section 8.3). Policy and revocation frames
// carry signed envelopes with up to 8 chain proofs of 1024 links, so the bound matches the API body limit (16 MiB). Only
// the control stream of an admitted carrier reads frames this large.
const maxFrameBytes = 16 << 20

// maxHelloBytes bounds the first control frame, read before the key is checked (audit F1). A Hello carries IDs,
// versions and a few addresses.
const maxHelloBytes = 64 << 10

// maxHeaderBytes bounds a client StreamHeader (clientstream.MaxHeader).
const maxHeaderBytes = clientstream.MaxHeader

// readChunk is how much of a frame body is read at a time. A peer that announces a large frame and stalls holds
// at most what it actually sent, not the announced length (audit F1).
const readChunk = 32 << 10

// errFrameTooLarge is returned for frames above the limit of the read.
var errFrameTooLarge = errors.New("relay: frame exceeds its limit")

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

// readFrame reads one frame written by writeFrame into m. A frame above limit is refused before any of its body is
// read, and the body is read in chunks, so memory follows the bytes received.
func readFrame(r io.Reader, m proto.Message, limit int) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := int64(binary.BigEndian.Uint32(hdr[:]))
	if n > int64(limit) {
		return errFrameTooLarge
	}
	var body bytes.Buffer
	for body.Len() < int(n) {
		chunk := min(n-int64(body.Len()), readChunk)
		if _, err := io.CopyN(&body, r, chunk); err != nil {
			if errors.Is(err, io.EOF) {
				return io.ErrUnexpectedEOF
			}
			return err
		}
	}
	return proto.Unmarshal(body.Bytes(), m)
}
