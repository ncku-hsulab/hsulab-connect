// Package machinereport turns the body of a signed hsulab.machine-report/1 into what Connect and the relay use. The
// body is {"protobuf": "<base64 std of the legacy control message for the kind>"} (protocol v0.11.3): it is decoded into
// the matching controlv1 message, and the same item the report frame used to produce is built from it.
package machinereport

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// ErrUnknownKind is a report kind that has no legacy message to decode.
var ErrUnknownKind = errors.New("machine report kind has no protobuf body")

// ErrBody is a body that is not the {"protobuf": ...} object of its kind.
var ErrBody = errors.New("machine report body is not a protobuf object")

// message decodes the body's protobuf bytes into m.
func message(body []byte, m proto.Message) error {
	var b struct {
		Protobuf *string `json:"protobuf"`
	}
	// An empty legacy message (no fields set) is a valid, empty string: only a missing key is refused.
	if err := json.Unmarshal(body, &b); err != nil || b.Protobuf == nil {
		return ErrBody
	}
	raw, err := base64.StdEncoding.DecodeString(*b.Protobuf)
	if err != nil {
		return ErrBody
	}
	if err := proto.Unmarshal(raw, m); err != nil {
		return fmt.Errorf("%w: %w", ErrBody, err)
	}
	return nil
}

// Metrics decodes a metrics report body.
func Metrics(body []byte) (*controlv1.Metrics, error) {
	var m controlv1.Metrics
	if err := message(body, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// Item decodes the body of a report kind and returns the item the stored report is written from, with the machine and
// the report time. A kind whose effect is none (metrics) returns a nil item.
func Item(kind, machineID, at string, body []byte) (map[string]any, error) {
	switch kind {
	case "inventory":
		var m controlv1.Inventory
		if err := message(body, &m); err != nil {
			return nil, err
		}
		return inventoryItem(&m, machineID, at), nil
	case "directory_status":
		var m controlv1.DirectoryStatus
		if err := message(body, &m); err != nil {
			return nil, err
		}
		return map[string]any{"type": kind, "machineId": machineID, "at": at, "trusted": m.GetTrusted(), "kid": m.GetKid()}, nil
	case "route_state":
		var m controlv1.RouteState
		if err := message(body, &m); err != nil {
			return nil, err
		}
		entries := make([]map[string]any, 0, len(m.GetRoutes()))
		for _, e := range m.GetRoutes() {
			entries = append(entries, map[string]any{"routeId": e.GetRouteId(), "health": e.GetHealth().String()})
		}
		return map[string]any{"type": kind, "machineId": machineID, "at": at, "routes": entries}, nil
	case "local_accounts":
		var m controlv1.LocalAccounts
		if err := message(body, &m); err != nil {
			return nil, err
		}
		return localAccountsItem(&m, machineID), nil
	case "sshd_status":
		var m controlv1.SshdStatus
		if err := message(body, &m); err != nil {
			return nil, err
		}
		return sshdItem(&m, machineID, at), nil
	case "command_result":
		var m controlv1.CommandResult
		if err := message(body, &m); err != nil {
			return nil, err
		}
		return map[string]any{"type": kind, "machineId": machineID, "commandId": m.GetId(), "ok": m.GetOk(), "errorCode": m.GetErrorCode(), "at": at}, nil
	case "policy_result":
		var m controlv1.PolicyResult
		if err := message(body, &m); err != nil {
			return nil, err
		}
		return map[string]any{"type": kind, "machineId": machineID, "version": m.GetVersion(), "ok": m.GetOk(), "errorCode": m.GetErrorCode(), "at": at}, nil
	case "account_removal_result":
		var m controlv1.AccountRemovalResult
		if err := message(body, &m); err != nil {
			return nil, err
		}
		return map[string]any{"type": kind, "machineId": machineID, "removalId": m.GetRemovalId(), "ok": m.GetOk(), "errorCode": m.GetCode(), "at": at}, nil
	case "account_create_result":
		var m controlv1.AccountCreateResult
		if err := message(body, &m); err != nil {
			return nil, err
		}
		return map[string]any{"type": kind, "machineId": machineID, "confirmationId": m.GetConfirmationId(), "ok": m.GetOk(), "errorCode": m.GetCode(), "at": at}, nil
	case "daemon_hello":
		var m controlv1.Hello
		if err := message(body, &m); err != nil {
			return nil, err
		}
		return map[string]any{"type": kind, "machineId": machineID, "at": at, "daemonVersion": m.GetDaemonVersion(), "os": m.GetOs(), "policyVersion": m.GetPolicyVersion()}, nil
	case "metrics":
		return nil, nil
	}
	return nil, ErrUnknownKind
}

// ReportTime is the time a report was issued, as the RFC 3339 text the stored items carry.
func ReportTime(t time.Time) string { return t.UTC().Format(time.RFC3339) }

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

func localAccountsItem(la *controlv1.LocalAccounts, machineID string) map[string]any {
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
	return map[string]any{"type": "local_accounts", "machineId": machineID, "accounts": accounts}
}

func sshdItem(st *controlv1.SshdStatus, machineID, at string) map[string]any {
	// The lists are passed whole: the daemon cuts them at the caps, and Connect refuses a report that is still over one.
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
	}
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

// Message returns an empty legacy control message for a report kind: the type its body decodes into.
func Message(kind string) (proto.Message, error) {
	switch kind {
	case "inventory":
		return &controlv1.Inventory{}, nil
	case "metrics":
		return &controlv1.Metrics{}, nil
	case "directory_status":
		return &controlv1.DirectoryStatus{}, nil
	case "route_state":
		return &controlv1.RouteState{}, nil
	case "local_accounts":
		return &controlv1.LocalAccounts{}, nil
	case "sshd_status":
		return &controlv1.SshdStatus{}, nil
	case "command_result":
		return &controlv1.CommandResult{}, nil
	case "policy_result":
		return &controlv1.PolicyResult{}, nil
	case "account_removal_result":
		return &controlv1.AccountRemovalResult{}, nil
	case "account_create_result":
		return &controlv1.AccountCreateResult{}, nil
	case "daemon_hello":
		return &controlv1.Hello{}, nil
	}
	return nil, ErrUnknownKind
}

// Decode returns the legacy control message of a report kind, decoded from the body. It is the typed form the relay acts
// on (a result clears a command, a removal, a policy result counts); Item builds the stored item from the same message.
func Decode(kind string, body []byte) (proto.Message, error) {
	m, err := Message(kind)
	if err != nil {
		return nil, err
	}
	if err := message(body, m); err != nil {
		return nil, err
	}
	return m, nil
}
