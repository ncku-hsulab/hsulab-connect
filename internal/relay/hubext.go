package relay

import (
	"errors"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// errMachineOffline is returned when a message cannot be delivered because the machine has no
// active control stream. Callers treat it as "later": the state is sent on the next Hello.
var errMachineOffline = errors.New("relay: machine is offline")

// sendToMachine sends one control message to the active carrier of a machine.
func (h *hub) sendToMachine(machineID string, env *controlv1.Envelope) error {
	c := h.activeCarrier(machineID)
	if c == nil {
		return errMachineOffline
	}
	return c.send(env)
}

// setMetricsMode tells the active carrier which sampling interval to use.
func (h *hub) setMetricsMode(machineID string, watching bool) {
	_ = h.sendToMachine(machineID, metricsModeEnvelopeFor(watching))
}

// enqueueCommand adds a pending command unless one with the same ID is already queued.
func (h *hub) enqueueCommand(machineID string, cmd pendingCommand) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ms := h.machineLocked(machineID)
	for _, p := range ms.commands {
		if p.id == cmd.id {
			return
		}
	}
	ms.commands = append(ms.commands, cmd)
}

// pendingCommands returns the commands waiting for CommandResult.
func (h *hub) pendingCommands(machineID string) []pendingCommand {
	h.mu.Lock()
	defer h.mu.Unlock()
	ms, ok := h.machines[machineID]
	if !ok {
		return nil
	}
	return append([]pendingCommand(nil), ms.commands...)
}

// commandsToSend marks the pending commands that have not been sent on the machine's active
// carrier as sent and returns them with that carrier. With want set, it does so only when want is the
// active carrier; with only set, it considers that command alone. The caller sends them; a reconnect
// brings a new carrier, so the commands go out again there.
func (h *hub) commandsToSend(machineID string, want *carrier, only string) (*carrier, []pendingCommand) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ms, ok := h.machines[machineID]
	if !ok || ms.active == nil || (want != nil && want != ms.active) {
		return nil, nil
	}
	var out []pendingCommand
	for i := range ms.commands {
		p := &ms.commands[i]
		if p.sentOn == ms.active || (only != "" && p.id != only) {
			continue
		}
		p.sentOn = ms.active
		out = append(out, *p)
	}
	return ms.active, out
}

// finishCommand removes a command after its CommandResult, or when connect-api cancels it.
func (h *hub) finishCommand(machineID, id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ms, ok := h.machines[machineID]
	if !ok {
		return
	}
	kept := ms.commands[:0]
	for _, p := range ms.commands {
		if p.id != id {
			kept = append(kept, p)
		}
	}
	ms.commands = kept
}

// setAckedRevision records the highest revocation sequence a daemon acknowledged.
func (h *hub) setAckedRevision(machineID string, seq uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if ms, ok := h.machines[machineID]; ok && seq > ms.ackedRev {
		ms.ackedRev = seq
	}
}

// drained reports whether a control carrier that was replaced by a migration has no streams left.
func (h *hub) drained(c *carrier) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !c.draining {
		return false
	}
	for p := range h.pipes {
		if p.clientCarrier == c || p.targetCarrier == c {
			return false
		}
	}
	return true
}

// dropMachine sends Goodbye{removed} to every carrier of a removed machine and closes them.
func (h *hub) dropMachine(machineID string) {
	h.mu.Lock()
	ms, ok := h.machines[machineID]
	var victims []*carrier
	if ok {
		for c := range ms.carriers {
			victims = append(victims, c)
		}
		ms.commands = nil
		ms.active = nil
		ms.carriers = make(map[*carrier]struct{})
		h.setPresenceLocked(ms, false, ms.transport, nil)
	}
	h.mu.Unlock()
	for _, c := range victims {
		h.r.goodbye(c, goodbyeRemoved)
	}
}

// goodbyeAll sends Goodbye{shutdown} to every carrier without closing it, so that streams can
// finish within the grace period.
func (h *hub) goodbyeAll(reason string) {
	h.mu.Lock()
	victims := make([]*carrier, 0, len(h.carriers))
	for c := range h.carriers {
		victims = append(victims, c)
	}
	h.mu.Unlock()
	for _, c := range victims {
		h.r.metrics.goodbyes.Inc(reason)
		if c.ctrl != nil {
			_ = c.sendNow(goodbyeEnvelope(reason, h.r.retryHintMS(reason, len(victims))))
		}
	}
}

// closeAll closes every carrier and cuts every pipe.
func (h *hub) closeAll() {
	h.cutPipes(func(*pipe) bool { return true }, goodbyeShutdown)
	h.mu.Lock()
	victims := make([]*carrier, 0, len(h.carriers))
	for c := range h.carriers {
		victims = append(victims, c)
	}
	h.mu.Unlock()
	for _, c := range victims {
		c.close()
	}
}

// pipeCount returns the number of open pipes.
func (h *hub) pipeCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.pipes)
}
