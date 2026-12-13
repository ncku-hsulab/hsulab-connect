// Package ipam assigns a stable pair of overlay addresses to a registered machine.
package ipam

import (
	"context"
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
		n, err = q.AllocateMeshHost(ctx, id)
	}
	if err != nil {
		return Lease{}, err
	}
	return FromHost(n)
}

// FromHost derives the address pair without allocating or writing a lease.
func FromHost(n int32) (Lease, error) {
	if n < 256 || n > 65534 {
		return Lease{}, errors.New("invalid mesh host number")
	}
	hi, lo := byte(n>>8), byte(n&255)
	return Lease{IPv4: netip.AddrFrom4([4]byte{10, 77, hi, lo}), IPv6: netip.AddrFrom16([16]byte{0xfd, 0x68, 0x73, 0x75, 0x6c, 0x61, 14: hi, 15: lo})}, nil
}
