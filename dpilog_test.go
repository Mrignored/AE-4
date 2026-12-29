package main

import (
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A restarted peer whose clock went backwards numbers below the old maximum; loss
// accounting must start again there instead of staying blind.
func TestDPILossFollowsPeerBackwards(t *testing.T) {
	d := newDPILogger(&DPILogConfig{})
	d.observePeerPacket(1<<40, 0)
	for i := uint64(1); i <= 10; i++ {
		d.observePeerPacket(1<<39+i, 0)
	}
	if got := d.seqMax.Load(); got != 1<<39+10 {
		t.Fatalf("seqMax = %d, want it to follow the peer to %d", got, uint64(1<<39+10))
	}
	if first, cnt := d.seqFirst.Load(), d.seqCount.Load(); first != 1<<39+1 || cnt != 10 {
		t.Fatalf("first=%d count=%d after rebase", first, cnt)
	}
	// Ordinary reordering must not rebase.
	d.observePeerPacket(1<<39+5, 0)
	if d.seqMax.Load() != 1<<39+10 || d.seqReorder.Load() != 1 {
		t.Fatal("small reorder mishandled")
	}
}

func TestDPIReportOrderAcrossRotation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "dpi.jsonl")
	write := func(path string, from, n int, tx float64) {
		var b strings.Builder
		for i := from; i < from+n; i++ {
			line, _ := json.Marshal(dpiEvent{
				TS:    time.Now().Add(time.Duration(i-100) * time.Second).UTC().Format(time.RFC3339),
				Event: evBlackhole, Severity: sevHigh, Message: "finding-" + string(rune('A'+i)),
			})
			b.Write(append(line, '\n'))
		}
		line, _ := json.Marshal(dpiEvent{TS: time.Now().UTC().Format(time.RFC3339), Event: evHealth,
			Severity: sevInfo, Detail: map[string]any{"tx_packets": tx}})
		b.Write(append(line, '\n'))
		os.WriteFile(path, []byte(b.String()), 0o600)
	}
	write(p+".1", 0, 15, 11111111) // older
	write(p, 15, 15, 22222222)     // newer

	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	done := make(chan string)
	go func() { b, _ := io.ReadAll(r); done <- string(b) }()
	err := dpiReport(p, time.Hour)
	w.Close()
	os.Stdout = old
	out := <-done
	if err != nil {
		t.Fatal(err)
	}
	// 30 findings, the last 20 are K..Z and beyond: the newest must be there, the oldest not.
	newest, oldest := "finding-"+string(rune('A'+29)), "finding-A\n"
	if !strings.Contains(out, newest) || strings.Contains(out, oldest) {
		t.Fatalf("report does not keep the most recent findings:\n%s", out)
	}
	if !strings.Contains(out, "22222222") {
		t.Fatalf("health section is not the latest one, or is not printed as an integer:\n%s", out)
	}
}

func TestDPIAggregateBytesPerWindow(t *testing.T) {
	d := newDPILogger(&DPILogConfig{})
	src := netip.MustParseAddrPort("192.0.2.1:9")
	d.observeStranger(evScanUnauth, src, make([]byte, 100), 0, "")
	d.flushSources()
	<-d.events
	d.observeStranger(evScanUnauth, src, make([]byte, 40), 0, "")
	d.flushSources()
	if e := <-d.events; e.Count != 1 || e.Bytes != 40 {
		t.Fatalf("second window: count=%d bytes=%d, want 1 and 40", e.Count, e.Bytes)
	}
}
