package api

import "encoding/json"

// storedInventory is machines.inventory as the relay writes it (relay.handleInventory): the daemon's
// Inventory message in camelCase. Rows written before the hardware fields have only the first six.
type storedInventory struct {
	CPUModel         string `json:"cpuModel"`
	CPUCores         uint32 `json:"cpuCores"`
	MemoryTotalBytes uint64 `json:"memoryTotalBytes"`
	GPUs             []struct {
		Name             string `json:"name"`
		MemoryTotalBytes uint64 `json:"memoryTotalBytes"`
		Vendor           string `json:"vendor"`
		DriverVersion    string `json:"driverVersion"`
	} `json:"gpus"`
	Disks []struct {
		Mount      string `json:"mount"`
		TotalBytes uint64 `json:"totalBytes"`
	} `json:"disks"`
	CPUVendor        string `json:"cpuVendor"`
	CPUPhysicalCores uint32 `json:"cpuPhysicalCores"`
	CPUBaseHz        uint64 `json:"cpuBaseHz"`
	CPUMaxHz         uint64 `json:"cpuMaxHz"`
	MemoryType       string `json:"memoryType"`
	MemorySpeedMTs   uint32 `json:"memorySpeedMTs"`
	SystemVendor     string `json:"systemVendor"`
	SystemModel      string `json:"systemModel"`
	Drives           []struct {
		Model     string `json:"model"`
		SizeBytes uint64 `json:"sizeBytes"`
		Kind      string `json:"kind"`
	} `json:"drives"`
	Interfaces []struct {
		Name      string `json:"name"`
		Kind      string `json:"kind"`
		SpeedMbps uint32 `json:"speedMbps"`
	} `json:"interfaces"`
}

// inventoryOut is the contract's Inventory (openapi.yaml): grouped the way the 硬體 page shows it,
// with every fact the machine could not read left out rather than zero or empty. Nil when no
// inventory has arrived or the stored document does not parse.
func inventoryOut(raw []byte) any {
	if len(raw) == 0 {
		return nil
	}
	var in storedInventory
	if json.Unmarshal(raw, &in) != nil {
		return nil
	}
	out := map[string]any{}
	cpu := facts{}
	cpu.str("vendor", in.CPUVendor)
	cpu.str("model", in.CPUModel)
	cpu.num("cores", uint64(in.CPUPhysicalCores))
	cpu.num("threads", uint64(in.CPUCores))
	cpu.num("baseHz", in.CPUBaseHz)
	cpu.num("maxHz", in.CPUMaxHz)
	if len(cpu) > 0 {
		out["cpu"] = map[string]any(cpu)
	}
	memory := facts{}
	memory.num("totalBytes", in.MemoryTotalBytes)
	memory.str("type", in.MemoryType)
	memory.num("speedMTs", uint64(in.MemorySpeedMTs))
	if len(memory) > 0 {
		out["memory"] = map[string]any(memory)
	}
	system := facts{}
	system.str("vendor", in.SystemVendor)
	system.str("model", in.SystemModel)
	if len(system) > 0 {
		out["system"] = map[string]any(system)
	}
	gpus := make([]map[string]any, 0, len(in.GPUs))
	for _, g := range in.GPUs {
		f := facts{}
		f.str("vendor", g.Vendor)
		f.str("model", g.Name)
		f.num("memoryBytes", g.MemoryTotalBytes)
		f.str("driverVersion", g.DriverVersion)
		gpus = append(gpus, f)
	}
	out["gpus"] = gpus
	drives := make([]map[string]any, 0, len(in.Drives))
	for _, d := range in.Drives {
		f := facts{}
		f.str("model", d.Model)
		f.num("sizeBytes", d.SizeBytes)
		f.str("kind", d.Kind)
		drives = append(drives, f)
	}
	out["drives"] = drives
	interfaces := make([]map[string]any, 0, len(in.Interfaces))
	for _, i := range in.Interfaces {
		if i.Name == "" {
			continue
		}
		f := facts{"name": i.Name}
		f.str("kind", i.Kind)
		f.num("speedMbps", uint64(i.SpeedMbps))
		interfaces = append(interfaces, f)
	}
	out["interfaces"] = interfaces
	disks := make([]map[string]any, 0, len(in.Disks))
	for _, d := range in.Disks {
		f := facts{"mount": d.Mount}
		f.num("totalBytes", d.TotalBytes)
		disks = append(disks, f)
	}
	out["disks"] = disks
	return out
}

// facts is one group of the inventory; unknown values are not set.
type facts map[string]any

func (f facts) str(key, value string) {
	if value != "" {
		f[key] = value
	}
}

func (f facts) num(key string, value uint64) {
	if value != 0 {
		f[key] = value
	}
}
