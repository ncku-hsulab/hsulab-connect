// Package ipam assigns a stable pair of overlay addresses to a registered machine.
package ipam

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// Lease is derived from one permanent database host number.
type Lease struct{ IPv4, IPv6 netip.Addr }

// Ensure runs inside the caller's enrollment or migration transaction. Lock before
// reading, so retries and concurrent calls do not consume scarce host numbers.
func Ensure(ctx context.Context, q *db.Queries, id uuid.UUID) (Lease, error) {
	if _, err := q.LockMachine(ctx, id); err != nil {
		return Lease{}, err
	}
	m, err := q.GetMachine(ctx, id)
	if err != nil {
		return Lease{}, err
	}
	if m.DisabledAt.Valid {
		return Lease{}, errors.New("machine disabled")
	}
	n, err := q.GetMeshHost(ctx, uuid.NullUUID{UUID: id, Valid: true})
	if errors.Is(err, pgx.ErrNoRows) {
		n, err = allocate(ctx, q, id)
	}
	if err != nil {
		return Lease{}, err
	}
	return FromHost(n)
}

// allocate draws host numbers at random, so an address says nothing about enrollment order.
// The pool holds about 64,000 numbers; a draw that is taken is simply drawn again.
func allocate(ctx context.Context, q *db.Queries, id uuid.UUID) (int32, error) {
	for range 128 {
		var raw [2]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return 0, err
		}
		n := int32(binary.BigEndian.Uint16(raw[:]))
		if !assignable(n) {
			continue
		}
		got, err := q.AllocateMeshHost(ctx, db.AllocateMeshHostParams{HostNumber: n, MachineID: id})
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		return got, err
	}
	return 0, errors.New("mesh address pool exhausted")
}

// assignable excludes the reserved first /24 and host numbers whose last octet is 0 or 255:
// they are valid in a /16 but read as a network or broadcast address.
func assignable(n int32) bool {
	return n >= 256 && n <= 65534 && n&255 != 0 && n&255 != 255
}

// FromHost derives the address pair without allocating or writing a lease.
func FromHost(n int32) (Lease, error) {
	if n < 256 || n > 65534 || !assignable(n) {
		return Lease{}, errors.New("invalid mesh host number")
	}
	hi, lo := byte(n>>8), byte(n&255)
	return Lease{IPv4: netip.AddrFrom4([4]byte{10, 77, hi, lo}), IPv6: netip.AddrFrom16([16]byte{0xfd, 0x68, 0x73, 0x75, 0x6c, 0x61, 14: hi, 15: lo})}, nil
}
