//go:build linux

package netenforce

import (
	"bytes"
	"encoding/binary"
	"net/netip"

	"github.com/safedep/dry/log"
	"github.com/safedep/pmg/internal/netenforce/bpf"
)

// onUnroutedRecord gives one record of the kernel to the policy.
func (h *linuxHandle) onUnroutedRecord(raw []byte) {
	ev, err := decodeUnrouted(raw)
	if err != nil {
		log.Debugf("enforce: decode unrouted record: %v", err)
		return
	}
	if h.policy.OnUnrouted != nil {
		h.policy.OnUnrouted(h.unroutedRecord(ev))
	}
}

func decodeUnrouted(raw []byte) (bpf.EnforceUnroutedEvent, error) {
	var ev bpf.EnforceUnroutedEvent
	err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &ev)
	return ev, err
}

func (h *linuxHandle) unroutedRecord(ev bpf.EnforceUnroutedEvent) UnroutedRecord {
	k := ev.Key
	return UnroutedRecord{
		Dst:  netip.AddrPortFrom(decodeAddr(k.Family, k.Addr), k.Port),
		Exe:  h.paths.path(ev.Tgid, k.ExeDev, k.ExeIno),
		Comm: commString(ev.Comm),
		PID:  ev.Tgid,
	}
}

// warnRingFull tells the operator how many new programs and destinations
// have no record, because the ring buffer was full when the kernel saw them.
func (h *linuxHandle) warnRingFull() {
	counters, err := h.Counters()
	if err != nil {
		log.Warnf("enforce: read the counters of the unrouted record: %v", err)
		return
	}
	if n := counters[ActionUnroutedRingFull]; n > 0 {
		log.Warnf("enforce: the kernel dropped %d unrouted records, because the ring buffer was full", n)
	}
}
