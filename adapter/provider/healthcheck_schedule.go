package provider

import (
	"sort"
	"sync"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

// Probe scheduling for the provider health check.
//
// Until now every round probed every proxy in subscription order at the
// same urgency. That was written when pools held ~1,000 nodes; the shipped
// configs now carry ~3,700, and at the default concurrency a round with a
// realistic share of dead nodes takes longer than the check interval
// itself, so the checker runs back-to-back for as long as the device is
// awake and the nodes that matter wait behind thousands of dead ones for
// fresh delay data. Two changes, cadence only -- the stored alive/delay
// semantics of a probe that does run are untouched:
//
//   - Order: within one round, proxies that are alive are probed first
//     (most recently used first, then lowest delay), never-probed proxies
//     next, and dead proxies last, fewest consecutive failures first, so
//     the chronically dead end up at the tail of the queue.
//   - Backoff: a proxy that keeps failing is probed less and less often
//     (see probeShift). Any success, or real traffic through the proxy,
//     resets it to every round.
//
// The values below are vars so tests can drive the state machine at other
// settings; production uses the values measured on the synthetic rig
// (round-4 study, see the kernel goal's round4-implementation.md).
var (
	// healthCheckBackoffThreshold is the number of consecutive failed
	// rounds after which a proxy's probe cadence starts backing off.
	// Three rounds at the shipped 300 s interval is ~15 minutes of
	// confirmed dead before any cadence change, so a one-round blip
	// (a restarted server, a transient route loss) never backs off.
	healthCheckBackoffThreshold = 3

	// healthCheckBackoffStep is how many additional consecutive failures
	// raise the backoff by one more shift.
	healthCheckBackoffStep = 2

	// healthCheckBackoffMaxShift caps the backoff at probing every
	// 2^shift rounds. At the cap (shift 2, every 4th round) and the
	// shipped 300 s interval a dead proxy is still probed once every
	// ~20 minutes, which bounds how late a revived proxy is rediscovered
	// by the health check itself; real traffic rediscovers it instantly
	// via the reset in due().
	healthCheckBackoffMaxShift = uint(2)
)

// probeShift maps a consecutive-failure count to the backoff shift: the
// proxy is probed every 2^shift rounds.
func probeShift(consecutiveFailures int) uint {
	if consecutiveFailures < healthCheckBackoffThreshold {
		return 0
	}
	shift := 1 + uint(consecutiveFailures-healthCheckBackoffThreshold)/uint(healthCheckBackoffStep)
	if shift > healthCheckBackoffMaxShift {
		shift = healthCheckBackoffMaxShift
	}
	return shift
}

// probeState is one (task URL, proxy) pair's scheduling history. Failure
// state is per URL because aliveness in this codebase is per test URL:
// a proxy dead for one group's URL may be alive for another's.
type probeState struct {
	consecutiveFailures int
	lastProbeRound      uint64
	lastFailureAt       time.Time
	probed              bool
}

// probeTracker owns the round counter and every pair's state. A round is
// one executed check() pass; triggers that the singleDo coalesces away
// never advance it, so the cadence counts rounds that actually ran.
type probeTracker struct {
	mu     sync.Mutex
	round  uint64
	states map[string]*probeState
}

func newProbeTracker() *probeTracker {
	return &probeTracker{states: make(map[string]*probeState)}
}

func probeKey(url, name string) string { return url + "\x00" + name }

func (t *probeTracker) beginRound() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.round++
	return t.round
}

// due reports whether proxy should be probed in the given round for url.
// Real traffic through the proxy since its last recorded failure resets
// the backoff: a node the user is successfully using is not dead, whatever
// the probes said, and it goes back to every-round probing.
func (t *probeTracker) due(url string, proxy C.Proxy, round uint64) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	st, ok := t.states[probeKey(url, proxy.Name())]
	if !ok || !st.probed {
		return true
	}
	if st.consecutiveFailures > 0 {
		if lastUsed := proxyLastUsed(proxy); lastUsed.After(st.lastFailureAt) {
			st.consecutiveFailures = 0
		}
	}
	interval := uint64(1) << probeShift(st.consecutiveFailures)
	return round-st.lastProbeRound >= interval
}

// record stores the outcome of a probe that ran in the given round.
func (t *probeTracker) record(url, name string, round uint64, alive bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	key := probeKey(url, name)
	st, ok := t.states[key]
	if !ok {
		st = &probeState{}
		t.states[key] = st
	}
	st.probed = true
	st.lastProbeRound = round
	if alive {
		st.consecutiveFailures = 0
	} else {
		st.consecutiveFailures++
		st.lastFailureAt = time.Now()
	}
}

func (t *probeTracker) failures(url, name string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	if st, ok := t.states[probeKey(url, name)]; ok {
		return st.consecutiveFailures
	}
	return 0
}

func (t *probeTracker) measured(url, name string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	st, ok := t.states[probeKey(url, name)]
	return ok && st.probed
}

// prune drops state for proxies no longer in the provider, so a long-lived
// health check does not accumulate entries for removed nodes.
func (t *probeTracker) prune(names map[string]struct{}) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for key := range t.states {
		name := key
		for i := 0; i < len(key); i++ {
			if key[i] == 0 {
				name = key[i+1:]
				break
			}
		}
		if _, ok := names[name]; !ok {
			delete(t.states, key)
		}
	}
}

// lastUsedReporter is implemented by proxies that track real-traffic use
// (adapter.Proxy). Other proxy implementations simply report never-used.
type lastUsedReporter interface {
	LastUsedAt() time.Time
}

func proxyLastUsed(proxy C.Proxy) time.Time {
	if reporter, ok := proxy.(lastUsedReporter); ok {
		return reporter.LastUsedAt()
	}
	return time.Time{}
}

// orderProbeCandidates sorts proxies into this round's probe order for one
// task URL: alive first (most recently used first, then lowest last
// delay), never-probed next, dead last (fewest consecutive failures
// first). The sort is stable, so within equal keys the subscription order
// is preserved -- the first round after startup, when nothing has been
// probed yet, is exactly the old behavior.
func orderProbeCandidates(proxies []C.Proxy, url string, tracker *probeTracker) []C.Proxy {
	type candidate struct {
		proxy    C.Proxy
		tier     int
		lastUsed time.Time
		delay    uint16
		failures int
	}
	candidates := make([]candidate, len(proxies))
	for i, proxy := range proxies {
		c := candidate{proxy: proxy}
		switch {
		case !tracker.measured(url, proxy.Name()):
			c.tier = 1
		case proxy.AliveForTestUrl(url):
			c.tier = 0
			c.lastUsed = proxyLastUsed(proxy)
			c.delay = proxy.LastDelayForTestUrl(url)
		default:
			c.tier = 2
			c.failures = tracker.failures(url, proxy.Name())
		}
		candidates[i] = c
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if a.tier != b.tier {
			return a.tier < b.tier
		}
		switch a.tier {
		case 0:
			if !a.lastUsed.Equal(b.lastUsed) {
				return a.lastUsed.After(b.lastUsed)
			}
			return a.delay < b.delay
		case 2:
			return a.failures < b.failures
		}
		return false
	})
	ordered := make([]C.Proxy, len(candidates))
	for i, c := range candidates {
		ordered[i] = c.proxy
	}
	return ordered
}
