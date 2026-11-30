// Package noise wraps a transport.Stream in the Noise IK handshake and transport encryption used
// by FORWARD, SSH and UDP data streams (protocol section 8.7, Q4).
//
// Pattern: Noise_IK_25519_ChaChaPoly_BLAKE2s. The initiator is the requester (a CLI device or a
// client machine) and knows the responder's static key from a signed document. The responder is
// the target machine. The initiator's static key is sent encrypted in the first message, so the
// responder learns who is asking before it answers; Authorize runs at that point and a refused
// peer receives nothing back.
//
// Prologue: both sides pass the canonical bytes of the StreamHeader that was sent in the clear
// before the handshake. A relay that rewrites any header field makes the first message fail to
// decrypt, so header swapping is detected by the handshake itself.
//
// Framing: every Noise message is preceded by a uint16 big-endian length. Transport messages carry
// at most MaxPlaintext bytes of payload. Each direction rekeys (Noise REKEY) after RekeyFrames
// frames; both peers count frames identically, so no rekey message is sent.
package noise

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	flynn "github.com/flynn/noise"

	"github.com/ncku-hsulab/hsulab-connect/pkg/transport"
)

// ProtocolName is the Noise protocol name. It is fixed by the protocol; changing it is a new ALPN.
const ProtocolName = "Noise_IK_25519_ChaChaPoly_BLAKE2s"

const (
	// KeySize is the length of an X25519 public or private key.
	KeySize = 32
	// tagSize is the ChaCha20-Poly1305 authentication tag length.
	tagSize = 16
	// MaxMessage is the largest Noise message the uint16 length prefix can carry.
	MaxMessage = 65535
	// MaxPlaintext is the payload bytes per transport message.
	MaxPlaintext = MaxMessage - tagSize
	// RekeyFrames is how many transport messages each direction sends or receives before it
	// rekeys. At MaxPlaintext per frame this is about 1 GiB of payload.
	RekeyFrames = 1 << 16
	// HandshakeTimeout bounds the handshake when the caller sets no deadline of its own.
	HandshakeTimeout = 10 * time.Second
)

// ErrRefused means the responder's Authorize callback rejected the initiator. The initiator sees
// the stream end before the second handshake message.
var ErrRefused = errors.New("noise: peer refused")

// ErrHandshake means a handshake message failed to authenticate, for example because the peer
// holds another static key, or the prologue differs.
var ErrHandshake = errors.New("noise: handshake failed")

// ErrMessageTooLarge means a frame does not fit the length prefix or exceeds MaxMessage.
var ErrMessageTooLarge = errors.New("noise: message too large")

// Keypair is an X25519 static key.
type Keypair struct {
	Private []byte
	Public  []byte
}

// GenerateKeypair creates a fresh X25519 key pair.
func GenerateKeypair() (Keypair, error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Keypair{}, err
	}
	return Keypair{Private: k.Bytes(), Public: k.PublicKey().Bytes()}, nil
}

// KeypairFromPrivate derives the public key for a 32-byte X25519 private key.
func KeypairFromPrivate(private []byte) (Keypair, error) {
	k, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return Keypair{}, fmt.Errorf("noise: private key: %w", err)
	}
	return Keypair{Private: k.Bytes(), Public: k.PublicKey().Bytes()}, nil
}

// Authorize is called by the responder after it has decrypted the initiator's static key and
// before it sends the second message. A non-nil error refuses the handshake.
type Authorize func(initiatorStatic []byte) error

// Conn is an established, encrypted stream. Read and Write may run concurrently with each other;
// concurrent writers are serialized.
type Conn struct {
	stream transport.Stream
	remote []byte

	writeMu sync.Mutex
	send    *flynn.CipherState
	recv    *flynn.CipherState
	sent    uint64
	recvd   uint64

	readBuf []byte
	readErr error
}

// RemoteStatic is the peer's authenticated X25519 static key.
func (c *Conn) RemoteStatic() []byte { return bytes.Clone(c.remote) }

// Initiate runs the initiator side over stream. remoteStatic is the responder's pinned key.
// prologue must be the same bytes the responder uses (the canonical StreamHeader).
func Initiate(ctx context.Context, stream transport.Stream, local Keypair, remoteStatic, prologue []byte) (*Conn, error) {
	if len(remoteStatic) != KeySize {
		return nil, fmt.Errorf("noise: remote static key must be %d bytes", KeySize)
	}
	hs, err := newHandshake(true, local, remoteStatic, prologue)
	if err != nil {
		return nil, err
	}
	defer watchContext(ctx, stream)()
	if err := stream.SetDeadline(time.Now().Add(HandshakeTimeout)); err != nil {
		return nil, err
	}
	msg1, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHandshake, err)
	}
	if err := writeMessage(stream, msg1); err != nil {
		return nil, err
	}
	msg2, err := readMessage(stream)
	if err != nil {
		return nil, refusedOr(err)
	}
	_, cs1, cs2, err := hs.ReadMessage(nil, msg2)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHandshake, err)
	}
	if err := stream.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	// Initiator sends with the first cipher state and receives with the second.
	return newConn(stream, hs.PeerStatic(), cs1, cs2), nil
}

// Respond runs the responder side over stream. It reads the initiator's first message, runs
// authorize on the initiator's static key, and only then answers.
func Respond(ctx context.Context, stream transport.Stream, local Keypair, prologue []byte, authorize Authorize) (conn *Conn, err error) {
	hs, err := newHandshake(false, local, nil, prologue)
	if err != nil {
		return nil, err
	}
	// Any failure closes the stream, so the initiator sees the end at once instead of waiting.
	defer func() {
		if err != nil {
			_ = stream.Close()
		}
	}()
	defer watchContext(ctx, stream)()
	if err := stream.SetDeadline(time.Now().Add(HandshakeTimeout)); err != nil {
		return nil, err
	}
	msg1, err := readMessage(stream)
	if err != nil {
		return nil, err
	}
	if _, _, _, err := hs.ReadMessage(nil, msg1); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHandshake, err)
	}
	remote := hs.PeerStatic()
	if authorize != nil {
		if err := authorize(bytes.Clone(remote)); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrRefused, err)
		}
	}
	msg2, cs1, cs2, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHandshake, err)
	}
	if err := writeMessage(stream, msg2); err != nil {
		return nil, err
	}
	if err := stream.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	// Responder sends with the second cipher state and receives with the first.
	return newConn(stream, remote, cs2, cs1), nil
}

func newHandshake(initiator bool, local Keypair, remoteStatic, prologue []byte) (*flynn.HandshakeState, error) {
	cs := flynn.NewCipherSuite(flynn.DH25519, flynn.CipherChaChaPoly, flynn.HashBLAKE2s)
	hs, err := flynn.NewHandshakeState(flynn.Config{
		CipherSuite:   cs,
		Pattern:       flynn.HandshakeIK,
		Initiator:     initiator,
		Prologue:      bytes.Clone(prologue),
		StaticKeypair: flynn.DHKey{Private: bytes.Clone(local.Private), Public: bytes.Clone(local.Public)},
		PeerStatic:    bytes.Clone(remoteStatic),
	})
	if err != nil {
		return nil, fmt.Errorf("noise: %w", err)
	}
	return hs, nil
}

func newConn(stream transport.Stream, remote []byte, send, recv *flynn.CipherState) *Conn {
	return &Conn{stream: stream, remote: remote, send: send, recv: recv}
}

// watchContext closes the stream if ctx ends during the handshake. The returned func stops the
// watch once the handshake has returned.
func watchContext(ctx context.Context, stream transport.Stream) func() {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = stream.Close()
		case <-done:
		}
	}()
	return func() { close(done) }
}

// refusedOr maps a stream that ended before the second message to ErrRefused, since the
// responder closes without answering when it refuses.
func refusedOr(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("%w: stream closed before the responder answered", ErrRefused)
	}
	return err
}

// Read returns decrypted payload. A frame that fails authentication ends the connection.
func (c *Conn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(c.readBuf) == 0 {
		if c.readErr != nil {
			return 0, c.readErr
		}
		if err := c.readFrame(); err != nil {
			c.readErr = err
		}
	}
	n := copy(p, c.readBuf)
	c.readBuf = c.readBuf[n:]
	return n, nil
}

func (c *Conn) readFrame() error {
	if c.recvd > 0 && c.recvd%RekeyFrames == 0 {
		c.recv.Rekey()
	}
	ct, err := readMessage(c.stream)
	if err != nil {
		return err
	}
	pt, err := c.recv.Decrypt(nil, nil, ct)
	if err != nil {
		return fmt.Errorf("%w: frame does not authenticate", ErrHandshake)
	}
	c.recvd++
	c.readBuf = pt
	return nil
}

// Write encrypts p in frames of at most MaxPlaintext bytes.
func (c *Conn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	written := 0
	for written < len(p) {
		end := min(written+MaxPlaintext, len(p))
		if c.sent > 0 && c.sent%RekeyFrames == 0 {
			c.send.Rekey()
		}
		ct, err := c.send.Encrypt(nil, nil, p[written:end])
		if err != nil {
			return written, err
		}
		if err := writeMessage(c.stream, ct); err != nil {
			return written, err
		}
		c.sent++
		written = end
	}
	return written, nil
}

// CloseWrite half-closes the underlying stream.
func (c *Conn) CloseWrite() error { return c.stream.CloseWrite() }

// Close closes the underlying stream.
func (c *Conn) Close() error { return c.stream.Close() }

// SetDeadline sets the deadline on the underlying stream.
func (c *Conn) SetDeadline(t time.Time) error { return c.stream.SetDeadline(t) }

func writeMessage(w io.Writer, msg []byte) error {
	if len(msg) > MaxMessage {
		return ErrMessageTooLarge
	}
	buf := make([]byte, 2+len(msg))
	binary.BigEndian.PutUint16(buf, uint16(len(msg))) //nolint:gosec // bounded by MaxMessage above
	copy(buf[2:], msg)
	_, err := w.Write(buf)
	return err
}

func readMessage(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	msg := make([]byte, n)
	if _, err := io.ReadFull(r, msg); err != nil {
		return nil, err
	}
	return msg, nil
}
