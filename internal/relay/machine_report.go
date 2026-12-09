package relay

import (
	"encoding/base64"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
	"github.com/ncku-hsulab/hsulab-connect/internal/machinereport"
)

// handleMachineReport takes one signed hsulab.machine-report/1 from a daemon (M-5). The relay verifies it against the
// machine's pinned key, applies the effects it owns (a result clears a command or a removal, a metrics frame feeds the live
// samples), and forwards the canonical bytes verbatim: Connect verifies them again and stores them.
func (r *Relay) handleMachineReport(c *carrier, raw []byte) {
	refuse := func(code string) {
		r.metrics.refused.Inc(code)
		r.log.Warn("machine report refused", "machine", c.machineID, "code", code)
	}
	env, err := policy.DecodeEnvelope(raw)
	if err != nil {
		refuse("machine_report_invalid")
		return
	}
	pinned, _, err := r.pinnedMachineKey(c.machineID)
	if err != nil {
		refuse("machine_report_unknown_machine")
		return
	}
	rep, err := policy.Verifier{}.VerifyMachineReport(env, pinned)
	if err != nil || rep.MachineID != c.machineID {
		refuse("machine_report_invalid")
		return
	}
	msg, err := machinereport.Decode(rep.Kind, rep.Body)
	if err != nil {
		refuse("machine_report_invalid")
		return
	}
	switch m := msg.(type) {
	case *controlv1.CommandResult:
		r.hub.finishCommand(c.machineID, m.GetId())
	case *controlv1.PolicyResult:
		r.metrics.policyResults.Inc(boolLabel(m.GetOk()))
	case *controlv1.AccountRemovalResult:
		// Any result is terminal: the daemon has either removed the accounts or refused the document.
		r.dir.dropPendingRemoval(c.machineID, m.GetRemovalId())
	case *controlv1.Metrics:
		r.metrics.samples.Inc()
		r.meta.ingest(c.machineID, sampleFromProto(m), time.Now())
	}
	r.uplink.report(map[string]any{
		"type": "machine_report", "machineId": c.machineID,
		"reportBase64": base64.StdEncoding.EncodeToString(raw),
	})
}
