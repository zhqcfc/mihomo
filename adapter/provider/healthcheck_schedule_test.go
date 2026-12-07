package provider

import (
	"context"
	"errors"
	"fmt"
	"sync"
	stdatomic "sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/singledo"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
)

// scriptedProbe is a C.Proxy whose URLTest outcome is scripted: it
// succeeds while up is true and fails otherwise, after a fixed latency.
// It records every probe so tests can count probes per round.
type scriptedProbe struct {
	C.Proxy
	name    string
	delay   uint16
	latency time.Duration

	mu        sync.Mutex
	up        bool
	lastAlive bool
	calls     stdatomic.Int64
}

func newScriptedProbe(name string, up bool, latency time.Duration) *scriptedProbe {
	return &scriptedProbe{name: name, delay: 10, latency: latency, up: up}
}

func (p *scriptedProbe) Name() string { return p.name }

func (p *scriptedProbe) URLTest(ctx context.Context, _ string, _ utils.IntRanges[uint16]) (uint16, error) {
	p.calls.Add(1)
	if p.latency > 0 {
		select {
		case <-time.After(p.latency):
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
	p.mu.Lock()
	up := p.up
	p.lastAlive = up
	p.mu.Unlock()
	if !up {
		return 0, errors.New("scripted failure")
	}
	return p.delay, nil
}

func (p *scriptedProbe) AliveForTestUrl(string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lastAlive
}

func (p *scriptedProbe) LastDelayForTestUrl(string) uint16 {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.lastAlive {
		return 0xffff
	}
	return p.delay
}

func (p *scriptedProbe) setUp(up bool) {
	p.mu.Lock()
	p.up = up
	p.mu.Unlock()
}

// primeResult sets the outcome a previous probe would have left behind,
// for tests that drive the tracker directly instead of running URLTest.
func (p *scriptedProbe) primeResult(alive bool) {
	p.mu.Lock()
	p.lastAlive = alive
	p.mu.Unlock()
}

// usedProbe additionally reports a real-traffic last-used time.
type usedProbe struct {
	*scriptedProbe
	lastUsed time.Time
}

func (p *usedProbe) LastUsedAt() time.Time { return p.lastUsed }

func TestProbeShiftMapping(t *testing.T) {
	cases := []struct {
		failures int
		shift    uint
	}{
		{0, 0}, {1, 0}, {2, 0},
		{3, 1}, {4, 1},
		{5, 2}, {6, 2}, {50, 2},
	}
	for _, c := range cases {
		if got := probeShift(c.failures); got != c.shift {
			t.Errorf("probeShift(%d) = %d, want %d", c.failures, got, c.shift)
		}
	}
}

func TestProbeTrackerBackoffCadence(t *testing.T) {
	tracker := newProbeTracker()
	proxy := newScriptedProbe("dead", false, 0)
	url := "https://example.test"

	// Rounds 1-3: probed every round, three failures recorded.
	for round := uint64(1); round <= 3; round++ {
		if !tracker.due(url, proxy, round) {
			t.Fatalf("round %d: never-backed-off proxy must be due", round)
		}
		tracker.record(url, proxy.Name(), round, false)
	}
	// After 3 failures the cadence is every 2nd round: round 4 skipped,
	// round 5 probed (failure 4), round 6 skipped, round 7 probed
	// (failure 5 -> cap, every 4th round), rounds 8-10 skipped, 11 probed.
	wantDue := map[uint64]bool{4: false, 5: true, 6: false, 7: true, 8: false, 9: false, 10: false, 11: true}
	for round := uint64(4); round <= 11; round++ {
		due := tracker.due(url, proxy, round)
		if due != wantDue[round] {
			t.Fatalf("round %d: due = %v, want %v", round, due, wantDue[round])
		}
		if due {
			tracker.record(url, proxy.Name(), round, false)
		}
	}
	// A success resets to every round.
	tracker.record(url, proxy.Name(), 12, true)
	if !tracker.due(url, proxy, 13) {
		t.Fatal("after a success the proxy must be due every round")
	}
	if got := tracker.failures(url, proxy.Name()); got != 0 {
		t.Fatalf("failures after success = %d, want 0", got)
	}
}

func TestProbeTrackerResetOnRealTrafficUse(t *testing.T) {
	tracker := newProbeTracker()
	base := newScriptedProbe("used", false, 0)
	proxy := &usedProbe{scriptedProbe: base}
	url := "https://example.test"

	for round := uint64(1); round <= 3; round++ {
		tracker.due(url, proxy, round)
		tracker.record(url, proxy.Name(), round, false)
	}
	if tracker.due(url, proxy, 4) {
		t.Fatal("round 4 must be skipped by backoff before any use")
	}
	// Real traffic after the last failure clears the backoff.
	proxy.lastUsed = time.Now().Add(time.Second)
	if !tracker.due(url, proxy, 4) {
		t.Fatal("real-traffic use must reset the backoff")
	}
	if got := tracker.failures(url, proxy.Name()); got != 0 {
		t.Fatalf("failures after use reset = %d, want 0", got)
	}
}

func TestOrderProbeCandidates(t *testing.T) {
	tracker := newProbeTracker()
	url := "https://example.test"

	aliveSlow := newScriptedProbe("alive-slow", true, 0)
	aliveSlow.delay = 300
	aliveFast := newScriptedProbe("alive-fast", true, 0)
	aliveFast.delay = 50
	aliveUsed := &usedProbe{scriptedProbe: newScriptedProbe("alive-used", true, 0), lastUsed: time.Now()}
	aliveUsed.delay = 900 // worst delay, but used most recently
	fresh := newScriptedProbe("fresh", true, 0)
	deadNew := newScriptedProbe("dead-new", false, 0)
	deadOld := newScriptedProbe("dead-old", false, 0)

	// Round 1 probes: alive* succeed, dead* fail.
	for _, p := range []*scriptedProbe{aliveSlow, aliveFast, aliveUsed.scriptedProbe} {
		p.primeResult(true)
		tracker.record(url, p.Name(), 1, true)
	}
	deadNew.primeResult(false)
	tracker.record(url, deadNew.Name(), 1, false)
	// dead-old has failed three rounds.
	deadOld.primeResult(false)
	for round := uint64(1); round <= 3; round++ {
		tracker.record(url, deadOld.Name(), round, false)
	}
	tracker.record(url, deadNew.Name(), 2, false)

	proxies := []C.Proxy{deadOld, fresh, aliveSlow, deadNew, aliveFast, aliveUsed}
	ordered := orderProbeCandidates(proxies, url, tracker)
	got := make([]string, len(ordered))
	for i, p := range ordered {
		got[i] = p.Name()
	}
	want := []string{"alive-used", "alive-fast", "alive-slow", "fresh", "dead-new", "dead-old"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("order = %v, want %v", got, want)
	}
}

// TestHealthCheckBackoffReducesProbeVolume drives whole check() rounds
// over a synthetic provider (70% live, 30% dead) and verifies the probe
// count per round drops once the dead nodes back off, and that a revived
// node is probed again within the backoff cap.
func TestHealthCheckBackoffReducesProbeVolume(t *testing.T) {
	const liveCount, deadCount = 70, 30
	proxies := make([]C.Proxy, 0, liveCount+deadCount)
	dead := make([]*scriptedProbe, 0, deadCount)
	for i := 0; i < liveCount; i++ {
		proxies = append(proxies, newScriptedProbe(fmt.Sprintf("live-%d", i), true, time.Millisecond))
	}
	for i := 0; i < deadCount; i++ {
		p := newScriptedProbe(fmt.Sprintf("dead-%d", i), false, time.Millisecond)
		dead = append(dead, p)
		proxies = append(proxies, p)
	}

	hc := NewHealthCheck(proxies, "https://example.test", 1000, 300, false, nil)
	hc.singleDo = singledo.NewSingle[struct{}](0)
	t.Cleanup(hc.close)

	totalCalls := func() int64 {
		var total int64
		for _, p := range proxies {
			total += p.(*scriptedProbe).calls.Load()
		}
		return total
	}

	// Round 1 probes everything.
	before := totalCalls()
	hc.check()
	if got := totalCalls() - before; got != liveCount+deadCount {
		t.Fatalf("round 1 probed %d proxies, want %d", got, liveCount+deadCount)
	}

	// Drive rounds until the dead nodes reach the backoff cap, then
	// measure a steady-state round.
	for round := 0; round < 10; round++ {
		hc.check()
	}
	before = totalCalls()
	hc.check()
	steady := totalCalls() - before
	// At the cap the dead share contributes ~deadCount/4 probes per round.
	if steady >= liveCount+deadCount {
		t.Fatalf("steady-state round probed %d proxies, want fewer than %d", steady, liveCount+deadCount)
	}
	if steady < liveCount {
		t.Fatalf("steady-state round probed %d proxies, live nodes must always be probed (%d)", steady, liveCount)
	}

	// Revive one dead node: it must be probed within the cap's worst case
	// (every 4th round) and then return to every-round probing.
	revived := dead[0]
	revived.setUp(true)
	probedWithin := 0
	for round := 1; round <= 4; round++ {
		beforeCalls := revived.calls.Load()
		hc.check()
		if revived.calls.Load() > beforeCalls {
			probedWithin = round
			break
		}
	}
	if probedWithin == 0 {
		t.Fatal("revived node was not probed within 4 rounds")
	}
	callsAfterRevival := revived.calls.Load()
	hc.check()
	if revived.calls.Load() != callsAfterRevival+1 {
		t.Fatal("revived node must return to every-round probing after a success")
	}
}
