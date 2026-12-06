package api

import (
	"encoding/json"
	"testing"
)

// A row stored before the hardware fields (gpu-lab's, 2026-12-06) reads as the contract's groups:
// cpuCores was the logical count, so it is threads; nothing unknown is invented.
func TestInventoryOutOldRow(t *testing.T) {
	raw := `{"at":"2026-12-06T05:28:16Z","gpus":[{"name":"NVIDIA H100L-3-47C","memoryTotalBytes":50465865728}],"hash":"3b","type":"inventory",
		"disks":[{"mount":"/","totalBytes":1040318562304}],"cpuCores":64,"cpuModel":"INTEL(R) XEON(R) GOLD 6548Y+","machineId":"efb7","memoryTotalBytes":67378143232}`
	got, _ := json.Marshal(inventoryOut([]byte(raw)))
	want := `{"cpu":{"model":"INTEL(R) XEON(R) GOLD 6548Y+","threads":64},"disks":[{"mount":"/","totalBytes":1040318562304}],"drives":[],` +
		`"gpus":[{"memoryBytes":50465865728,"model":"NVIDIA H100L-3-47C"}],"interfaces":[],"memory":{"totalBytes":67378143232}}`
	if string(got) != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestInventoryOutHardware(t *testing.T) {
	raw := `{"cpuModel":"Apple M5","cpuCores":10,"cpuVendor":"Apple","cpuPhysicalCores":10,"memoryTotalBytes":34359738368,"memoryType":"LPDDR5",
		"systemVendor":"Apple","systemModel":"MacBook Pro","gpus":[{"name":"Apple M5","vendor":"Apple"}],
		"drives":[{"model":"APPLE SSD AP1024Z","sizeBytes":1000555581440,"kind":"nvme"}],"interfaces":[{"name":"en0","kind":"wifi"},{"kind":"wifi"}]}`
	got, _ := json.Marshal(inventoryOut([]byte(raw)))
	want := `{"cpu":{"cores":10,"model":"Apple M5","threads":10,"vendor":"Apple"},"disks":[],"drives":[{"kind":"nvme","model":"APPLE SSD AP1024Z","sizeBytes":1000555581440}],` +
		`"gpus":[{"model":"Apple M5","vendor":"Apple"}],"interfaces":[{"kind":"wifi","name":"en0"}],"memory":{"totalBytes":34359738368,"type":"LPDDR5"},` +
		`"system":{"model":"MacBook Pro","vendor":"Apple"}}`
	if string(got) != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if inventoryOut(nil) != nil || inventoryOut([]byte("not json")) != nil {
		t.Fatal("no inventory reads as null")
	}
}
