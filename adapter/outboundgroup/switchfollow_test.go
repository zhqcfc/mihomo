package outboundgroup

import (
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/health"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

func TestChainStaleForGroup(t *testing.T) {
	cases := []struct {
		name      string
		chain     C.Chain
		group     string
		newMember string
		want      bool
	}{
		{"stale member", C.Chain{"node-a", "group"}, "group", "node-b", true},
		{"current member", C.Chain{"node-a", "group"}, "group", "node-a", false},
		{"moved off direct", C.Chain{"DIRECT", "group"}, "group", "node-a", true},
		{"moved to direct, already direct", C.Chain{"DIRECT", "group"}, "group", "DIRECT", false},
		{"group absent", C.Chain{"node-a", "other"}, "group", "node-b", false},
		{"nested, member below is the subgroup", C.Chain{"leaf", "sub", "group"}, "group", "sub", false},
		{"nested, subgroup replaced", C.Chain{"leaf", "sub", "group"}, "group", "other-sub", true},
		{"inner group switch", C.Chain{"leaf", "sub", "group"}, "sub", "leaf", false},
		{"inner group switch, stale leaf", C.Chain{"leaf", "sub", "group"}, "sub", "node-b", true},
		{"group not last", C.Chain{"node-a", "group", "outer"}, "group", "node-b", true},
		{"chain too short", C.Chain{"group"}, "group", "node-b", false},
		{"empty chain", C.Chain{}, "group", "node-b", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := chainStaleForGroup(tc.chain, tc.group, tc.newMember); got != tc.want {
				t.Fatalf("chainStaleForGroup(%v, %q, %q) = %v, want %v", tc.chain, tc.group, tc.newMember, got, tc.want)
			}
		})
	}
}

var switchFollowTestSequence atomic.Uint64

func switchFollowUnique(base string) string {
	return fmt.Sprintf("%s-%d", base, switchFollowTestSequence.Add(1))
}

type switchFollowTestNetConn struct{}

func (switchFollowTestNetConn) Read([]byte) (int, error)         { return 0, nil }
func (switchFollowTestNetConn) Write(b []byte) (int, error)      { return len(b), nil }
func (switchFollowTestNetConn) Close() error                     { return nil }
func (switchFollowTestNetConn) LocalAddr() net.Addr              { return nil }
func (switchFollowTestNetConn) RemoteAddr() net.Addr             { return nil }
func (switchFollowTestNetConn) SetDeadline(time.Time) error      { return nil }
func (switchFollowTestNetConn) SetReadDeadline(time.Time) error  { return nil }
func (switchFollowTestNetConn) SetWriteDeadline(time.Time) error { return nil }

type switchFollowTestConn struct {
	N.ExtendedConn
	chain      C.Chain
	closeCalls atomic.Int32
}

func newSwitchFollowTestConn(chain C.Chain) *switchFollowTestConn {
	return &switchFollowTestConn{
		ExtendedConn: N.NewExtendedConn(switchFollowTestNetConn{}),
		chain:        chain,
	}
}

func (c *switchFollowTestConn) Close() error {
	c.closeCalls.Add(1)
	return nil
}

func (c *switchFollowTestConn) Chains() C.Chain               { return c.chain }
func (c *switchFollowTestConn) ProviderChains() C.Chain       { return nil }
func (c *switchFollowTestConn) AppendToChains(C.ProxyAdapter) {}
func (c *switchFollowTestConn) RemoteDestination() string     { return "example.com:443" }

func TestCloseStaleConnectionsClosesOnlyStaleMembers(t *testing.T) {
	group := switchFollowUnique("sf-group")
	otherGroup := switchFollowUnique("sf-other")
	stale := switchFollowUnique("sf-node-a")
	current := switchFollowUnique("sf-node-b")
	sub := switchFollowUnique("sf-sub")

	newTracker := func(chain C.Chain) (*switchFollowTestConn, statistic.Tracker) {
		conn := newSwitchFollowTestConn(chain)
		tracker := statistic.NewTCPTracker(conn, statistic.DefaultManager, &C.Metadata{}, nil, 0, 0, false)
		return conn, tracker
	}

	staleConn, staleTracker := newTracker(C.Chain{stale, group})
	currentConn, currentTracker := newTracker(C.Chain{current, group})
	directConn, directTracker := newTracker(C.Chain{"DIRECT", group})
	otherConn, otherTracker := newTracker(C.Chain{stale, otherGroup})
	nestedStaleConn, nestedStaleTracker := newTracker(C.Chain{stale, sub, group})
	nestedOKConn, nestedOKTracker := newTracker(C.Chain{stale, current, group})
	defer func() {
		_ = currentTracker.Close()
		_ = otherTracker.Close()
		_ = nestedOKTracker.Close()
	}()

	// Give the stale tracker the shape of a stalled connection — payload
	// sent, nothing back, closed quickly — so the test also proves the
	// switch close does not record a stall against the old member.
	if _, err := staleTracker.(io.Writer).Write([]byte("payload")); err != nil {
		t.Fatalf("write to stale tracker: %v", err)
	}
	if _, err := otherTracker.(io.Writer).Write([]byte("payload")); err != nil {
		t.Fatalf("write to other tracker: %v", err)
	}

	if closed := CloseStaleConnections(group, current); closed != 3 {
		t.Fatalf("CloseStaleConnections closed %d connections, want 3", closed)
	}

	for name, conn := range map[string]*switchFollowTestConn{
		"stale member":  staleConn,
		"direct member": directConn,
		"nested stale":  nestedStaleConn,
	} {
		if got := conn.closeCalls.Load(); got != 1 {
			t.Fatalf("%s: underlying conn closed %d times, want 1", name, got)
		}
	}
	for name, conn := range map[string]*switchFollowTestConn{
		"current member": currentConn,
		"other group":    otherConn,
		"nested current": nestedOKConn,
	} {
		if got := conn.closeCalls.Load(); got != 0 {
			t.Fatalf("%s: underlying conn closed %d times, want 0", name, got)
		}
	}

	if !staleTracker.Info().ClosedBySwitch.Load() {
		t.Fatal("closed tracker was not marked ClosedBySwitch")
	}
	if got := health.Incidents(health.ProxyKey(stale, "")); got != 0 {
		t.Fatalf("switch close recorded %d stall incidents against the old member, want 0", got)
	}

	// Control: the same shape of connection closed without the mark — here
	// by hand — does record a stall, so the zero above is the flag working
	// and not a broken stall path.
	_ = otherTracker.Close()
	if got := health.Incidents(health.ProxyKey(stale, "")); got == 0 {
		t.Fatal("unmarked close recorded no stall incident; stall reporting appears broken")
	}

	_ = staleTracker
	_ = directTracker
	_ = nestedStaleTracker
}

func TestSwitchFollowCoalescerCoalescesToLatestMember(t *testing.T) {
	var mu sync.Mutex
	var calls [][2]string
	coalescer := newSwitchFollowCoalescer(20*time.Millisecond, func(groupName, newMember string) int {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, [2]string{groupName, newMember})
		return 0
	})

	coalescer.schedule("g", "a", "b")
	coalescer.schedule("g", "b", "c") // burst: only the latest member matters
	coalescer.schedule("g", "c", "c") // no-op: already in effect
	coalescer.schedule("h", "a", "b") // independent group
	coalescer.schedule("i", "a", "a") // no-op from the start
	coalescer.schedule("j", "a", "")  // no member: nothing to follow to

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(calls)
		mu.Unlock()
		if n == 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 2 {
		t.Fatalf("coalescer fired %d sweeps, want 2: %v", len(calls), calls)
	}
	got := map[string]string{}
	for _, call := range calls {
		got[call[0]] = call[1]
	}
	if got["g"] != "c" {
		t.Fatalf("group g swept against %q, want latest member %q", got["g"], "c")
	}
	if got["h"] != "b" {
		t.Fatalf("group h swept against %q, want %q", got["h"], "b")
	}
}
