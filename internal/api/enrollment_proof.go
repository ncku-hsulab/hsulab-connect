package api

import (
	"bytes"
	"context"
	"encoding/json"
	"sort"

	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// machineProofFor returns the MACHINE link stored for an approved method A enrollment and the proof the
// machine presents when it originates forwards: the owner's live chain links up to the MACHINE link,
// root first (PROTOCOL.md 12.1, E2E-2 follow-ups; VerifyRequester reads the same shape). ok is false
// when no MACHINE link is stored for the machine key.
func (s *Server) machineProofFor(ctx context.Context, enr db.MachineEnrollment) (link json.RawMessage, proof []json.RawMessage, ok bool, err error) {
	if !enr.ApprovedByUserID.Valid {
		return nil, nil, false, nil
	}
	rows, err := s.st.Queries().ListDeviceKeysForUser(ctx, enr.ApprovedByUserID.UUID)
	if err != nil {
		return nil, nil, false, internalErr(err)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ChainSeq < rows[j].ChainSeq })
	var machine *db.UserDeviceKey
	for i := range rows {
		if rows[i].Kind == "MACHINE" && bytes.Equal(rows[i].PublicKey, enr.PublicKey) {
			machine = &rows[i]
		}
	}
	if machine == nil {
		return nil, nil, false, nil
	}
	for _, r := range rows {
		if r.ChainSeq > machine.ChainSeq || len(r.LinkEnvelope) == 0 {
			continue
		}
		proof = append(proof, json.RawMessage(r.LinkEnvelope))
	}
	return json.RawMessage(machine.LinkEnvelope), proof, true, nil
}
