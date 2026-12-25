package api

import (
	"bytes"
	"context"
	"encoding/json"
	"sort"

	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// machineProofFor returns the chain proof that the machine presents when it originates forwards (PROTOCOL.md 12.1a,
// "Design: enrollment approval bundle"): the owner's chain links up to the MACHINE entry, root first, and the MACHINE
// entry itself, which is the approval bundle. ok is false when no MACHINE entry is stored for the machine key.
func (s *Server) machineProofFor(ctx context.Context, enr db.MachineEnrollment) (proof []json.RawMessage, ok bool, err error) {
	if !enr.ApprovedByUserID.Valid {
		return nil, false, nil
	}
	rows, err := s.st.Queries().ListDeviceKeysForUser(ctx, enr.ApprovedByUserID.UUID)
	if err != nil {
		return nil, false, internalErr(err)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ChainSeq < rows[j].ChainSeq })
	var machine *db.UserDeviceKey
	for i := range rows {
		if rows[i].Kind == "MACHINE" && bytes.Equal(rows[i].PublicKey, enr.PublicKey) {
			machine = &rows[i]
		}
	}
	if machine == nil {
		return nil, false, nil
	}
	for _, r := range rows {
		if r.ChainSeq > machine.ChainSeq || len(r.LinkEnvelope) == 0 {
			continue
		}
		proof = append(proof, json.RawMessage(r.LinkEnvelope))
	}
	return proof, true, nil
}
