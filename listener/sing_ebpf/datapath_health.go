//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"cmp"
	"slices"
)

// InboundDatapathHealth pairs one active inbound's identity with the
// health snapshots of its two degradation observers: the datapath
// degradation reporter (nil when no reporter is running) and the TC
// interface update loop.
type InboundDatapathHealth struct {
	ID         uint64                    `json:"id"`
	Mode       string                    `json:"mode"`
	Datapath   *DatapathHealthSnapshot   `json:"datapath,omitempty"`
	Interfaces TCInterfaceHealthSnapshot `json:"interfaces"`
}

// DatapathHealthSnapshots returns the health record of every active
// eBPF inbound, in diagnostics-ID order. It only reads state the
// reporter and the interface loop already maintain, so unlike
// DiagnosticsContext it never touches the kernel and needs no
// serialization against other inspections.
func DatapathHealthSnapshots() []InboundDatapathHealth {
	ebpfDiagnostics.RLock()
	defer ebpfDiagnostics.RUnlock()
	result := make([]InboundDatapathHealth, 0, len(ebpfDiagnostics.inbounds))
	for inbound, id := range ebpfDiagnostics.inbounds {
		entry := InboundDatapathHealth{
			ID:         id,
			Mode:       inbound.mode,
			Interfaces: inbound.interfaceMonitor.healthSnapshot(),
		}
		if snapshot, ok := inbound.DatapathHealth(); ok {
			entry.Datapath = &snapshot
		}
		result = append(result, entry)
	}
	slices.SortFunc(result, func(a, b InboundDatapathHealth) int { return cmp.Compare(a.ID, b.ID) })
	return result
}
