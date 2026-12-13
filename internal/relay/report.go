package relay

import (
	"time"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// handleReport takes one plain report frame from a daemon (PROTOCOL.md 8.9). The frame is authenticated by the
// machine connection it arrives on: the machine ID is the carrier's, never a payload's. The relay applies the effects it
// owns and forwards one typed item to connect-api, built from the decoded message. Items are replacements or terminal
// results, and they leave the relay in the order received (one FIFO uplink queue).
func (r *Relay) handleReport(c *carrier, env *controlv1.Envelope) {
	if c.client != clientDaemon || c.machineID == "" {
		r.metrics.refused.Inc("report_no_machine_identity")
		r.log.Warn("report refused: no machine identity")
		return
	}
	id := c.machineID
	at := nowString()
	var item map[string]any
	switch body := env.GetBody().(type) {
	case *controlv1.Envelope_Hello:
		m := body.Hello
		if m.GetMachineId() != id {
			r.metrics.refused.Inc("report_machine_mismatch")
			r.log.Warn("hello report refused: machine mismatch", "machine", id)
			return
		}
		item = map[string]any{
			"type": "daemon_hello", "machineId": id, "at": at,
			"daemonVersion": m.GetDaemonVersion(), "os": m.GetOs(), "policyVersion": m.GetPolicyVersion(),
		}
	case *controlv1.Envelope_Inventory:
		item = inventoryItem(body.Inventory, id, at)
	case *controlv1.Envelope_Metrics:
		// Metrics are sampled for the live view and the 24 h ring; connect-api stores no report for them.
		r.metrics.samples.Inc()
		if sampleOverflow(body.Metrics) {
			r.metrics.limitDrops.Inc(limitSampleFields)
		}
		now := time.Now()
		r.meta.ingest(id, sampleFromProto(body.Metrics), now)
		r.hub.ingestTraffic(c, body.Metrics.GetMeshTraffic(), now)
		return
	case *controlv1.Envelope_RouteState:
		entries := make([]map[string]any, 0, len(body.RouteState.GetRoutes()))
		for _, e := range body.RouteState.GetRoutes() {
			entries = append(entries, map[string]any{"routeId": e.GetRouteId(), "health": e.GetHealth().String()})
		}
		item = map[string]any{"type": "route_state", "machineId": id, "at": at, "routes": entries}
	case *controlv1.Envelope_CommandResult:
		r.hub.finishCommand(id, body.CommandResult.GetId())
		item = map[string]any{
			"type": "command_result", "machineId": id, "at": at,
			"commandId": body.CommandResult.GetId(), "ok": body.CommandResult.GetOk(), "errorCode": body.CommandResult.GetErrorCode(),
		}
	case *controlv1.Envelope_PolicyResult:
		code := ""
		if !body.PolicyResult.GetOk() {
			code = metricLabel(body.PolicyResult.GetErrorCode())
		}
		r.metrics.policyResults.Inc(boolLabel(body.PolicyResult.GetOk()), code)
		item = map[string]any{
			"type": "policy_result", "machineId": id, "at": at,
			"version": body.PolicyResult.GetVersion(), "ok": body.PolicyResult.GetOk(), "errorCode": body.PolicyResult.GetErrorCode(),
		}
	case *controlv1.Envelope_LocalAccounts:
		item = localAccountsItem(body.LocalAccounts, id, at)
	case *controlv1.Envelope_AccountRemovalResult:
		// Any result is terminal: the daemon has either removed the accounts or refused the document.
		r.dir.dropPendingRemoval(id, body.AccountRemovalResult.GetRemovalId())
		item = map[string]any{
			"type": "account_removal_result", "machineId": id, "at": at,
			"removalId": body.AccountRemovalResult.GetRemovalId(), "ok": body.AccountRemovalResult.GetOk(),
			"errorCode": body.AccountRemovalResult.GetCode(),
		}
	case *controlv1.Envelope_AccountCreateResult:
		item = map[string]any{
			"type": "account_create_result", "machineId": id, "at": at,
			"confirmationId": body.AccountCreateResult.GetConfirmationId(), "ok": body.AccountCreateResult.GetOk(),
			"errorCode": body.AccountCreateResult.GetCode(),
		}
	case *controlv1.Envelope_SshdStatus:
		item = sshdItem(body.SshdStatus, id, at)
	default:
		return
	}
	r.uplink.report(item)
}

// inventoryItem is the stored inventory report: hardware facts only, empty values left out.
func inventoryItem(inv *controlv1.Inventory, machineID, at string) map[string]any {
	gpus := make([]map[string]any, 0, len(inv.GetGpus()))
	for _, g := range inv.GetGpus() {
		gpus = append(gpus, present(map[string]any{
			"name": g.GetName(), "memoryTotalBytes": g.GetMemoryTotalBytes(),
			"vendor": g.GetVendor(), "driverVersion": g.GetDriverVersion(),
		}))
	}
	disks := make([]map[string]any, 0, len(inv.GetDisks()))
	for _, d := range inv.GetDisks() {
		disks = append(disks, map[string]any{"mount": d.GetMount(), "totalBytes": d.GetTotalBytes()})
	}
	drives := make([]map[string]any, 0, len(inv.GetDrives()))
	for _, d := range inv.GetDrives() {
		drives = append(drives, present(map[string]any{"model": d.GetModel(), "sizeBytes": d.GetSizeBytes(), "kind": d.GetKind()}))
	}
	interfaces := make([]map[string]any, 0, len(inv.GetInterfaces()))
	for _, i := range inv.GetInterfaces() {
		interfaces = append(interfaces, present(map[string]any{"name": i.GetName(), "kind": i.GetKind(), "speedMbps": i.GetSpeedMbps()}))
	}
	report := present(map[string]any{
		"cpuModel": inv.GetCpuModel(), "cpuCores": inv.GetCpuCores(), "memoryTotalBytes": inv.GetMemoryTotalBytes(),
		"cpuVendor": inv.GetCpuVendor(), "cpuPhysicalCores": inv.GetCpuPhysicalCores(),
		"cpuBaseHz": inv.GetCpuBaseHz(), "cpuMaxHz": inv.GetCpuMaxHz(),
		"memoryType": inv.GetMemoryType(), "memorySpeedMTs": inv.GetMemorySpeedMts(),
		"systemVendor": inv.GetSystemVendor(), "systemModel": inv.GetSystemModel(),
	})
	report["type"], report["machineId"], report["at"], report["hash"] = "inventory", machineID, at, inv.GetHash()
	report["gpus"], report["disks"], report["drives"], report["interfaces"] = gpus, disks, drives, interfaces
	return report
}

// localAccountsItem is the full account ledger of a shared-server machine.
func localAccountsItem(la *controlv1.LocalAccounts, machineID, at string) map[string]any {
	accounts := make([]map[string]any, 0, len(la.GetAccounts()))
	for _, a := range la.GetAccounts() {
		if a == nil {
			continue
		}
		item := map[string]any{
			"username":  a.GetUsername(),
			"forUserId": a.GetForUserId(),
			"createdAt": a.GetCreatedAt().AsTime().UTC().Format(time.RFC3339),
			"groups":    append([]string{}, a.GetGroups()...),
		}
		if a.HomeBytes != nil {
			item["homeBytes"] = a.GetHomeBytes()
		}
		accounts = append(accounts, item)
	}
	return map[string]any{"type": "local_accounts", "machineId": machineID, "at": at, "accounts": accounts}
}

// sshdItem is the sshd status: listening, host keys and the accounts the policy maps.
func sshdItem(st *controlv1.SshdStatus, machineID, at string) map[string]any {
	// The lists are passed whole: the daemon cuts them at the caps, and connect-api refuses a report that is still over one.
	accounts := make([]map[string]any, 0, len(st.GetAccounts()))
	for _, a := range st.GetAccounts() {
		if a == nil || a.GetUsername() == "" {
			continue
		}
		accounts = append(accounts, map[string]any{"username": a.GetUsername(), "exists": a.GetExists(), "system": a.GetSystem()})
	}
	logins := make([]string, 0, len(st.GetLoginAccounts()))
	for _, name := range st.GetLoginAccounts() {
		if name != "" {
			logins = append(logins, name)
		}
	}
	return map[string]any{
		"type": "sshd_status", "machineId": machineID, "at": at,
		"listening": st.GetListening(), "hostKeys": st.GetHostKeys(), "accounts": accounts,
		"loginAccounts": logins, "loginAccountsReported": st.GetLoginAccountsReported(),
		"rootLogin": rootLoginWord(st.GetRootLogin()),
	}
}

// rootLoginWord is SshdStatus.root_login as stored: "allowed", "refused", or "" when the daemon did not say.
func rootLoginWord(v controlv1.SshdStatus_RootLogin) string {
	switch v {
	case controlv1.SshdStatus_ROOT_LOGIN_ALLOWED:
		return "allowed"
	case controlv1.SshdStatus_ROOT_LOGIN_REFUSED:
		return "refused"
	}
	return ""
}

// present drops the empty values, so an absent fact reads as unknown.
func present(m map[string]any) map[string]any {
	for k, v := range m {
		switch v := v.(type) {
		case string:
			if v == "" {
				delete(m, k)
			}
		case uint32:
			if v == 0 {
				delete(m, k)
			}
		case uint64:
			if v == 0 {
				delete(m, k)
			}
		}
	}
	return m
}
