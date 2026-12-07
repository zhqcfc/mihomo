package outboundgroup

import (
	"sync"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

// Switch-follow: when a group's effective selection changes, connections
// dialed through the group's previous member would otherwise stay on that
// member until they end on their own — a switch in the dashboard then looks
// like it did nothing for every long-lived connection the user has open.
// The helpers here close exactly those stale connections, so the apps
// behind them reconnect through the group's new selection. New connections
// need no help: every group resolves its member at dial time.

// switchFollowCoalesceDelay is how long a selection change waits before the
// stale connections are closed. Automatic groups can flip back and forth
// while health checks settle; coalescing a burst of changes into one sweep
// against the latest member avoids sweeping twice and the reconnect churn
// that would cause. One second is still immediate from the user's side of
// a manual switch.
const switchFollowCoalesceDelay = time.Second

// chainStaleForGroup reports whether a tracked connection entered through
// groupName but used a different direct member than newMember. Chain is
// ordered leaf-first (see outbound.Base.AppendToChains): if Chain[i] is the
// group, Chain[i-1] is the member the group actually dialed for this
// connection. Comparing only the direct member is what makes nesting
// compose: an outer group's switch closes connections whose member-below-
// it changed, and an inner group's own switch closes its own, independently.
// A group name occurs at most once in a chain — names are unique in the
// proxy map and a group cannot contain itself.
func chainStaleForGroup(chain C.Chain, groupName, newMember string) bool {
	for i := 1; i < len(chain); i++ {
		if chain[i] == groupName {
			return chain[i-1] != newMember
		}
	}
	return false
}

// CloseStaleConnections closes every tracked connection that entered
// through groupName via a member other than newMember, and returns how many
// were closed. Connections that never passed through the group, and
// connections already on newMember, are untouched — in particular a switch
// to the already-selected member closes nothing, and a connection whose
// member was DIRECT is only closed when the group moved away from DIRECT.
func CloseStaleConnections(groupName, newMember string) int {
	closed := 0
	statistic.DefaultManager.Range(func(t statistic.Tracker) bool {
		info := t.Info()
		if chainStaleForGroup(info.Chain, groupName, newMember) {
			// Mark before closing: tcpTracker.Close runs reportStall, and a
			// connection closed by a switch must not record a stall against
			// the member the selection moved away from.
			info.ClosedBySwitch.Store(true)
			_ = t.Close()
			closed++
		}
		return true
	})
	return closed
}

// switchFollowCoalescer coalesces stale-connection sweeps per group: while
// a sweep for a group is pending, further changes only update the member it
// will close against (and restart the wait), so a burst of flips produces
// one sweep against the latest selection.
type switchFollowCoalescer struct {
	mu      sync.Mutex
	delay   time.Duration
	closeFn func(groupName, newMember string) int
	pending map[string]*switchFollowRequest
}

type switchFollowRequest struct {
	oldMember string // earliest member of the burst, kept for the log line
	newMember string // latest member; the sweep closes against this one
	timer     *time.Timer
}

func newSwitchFollowCoalescer(delay time.Duration, closeFn func(groupName, newMember string) int) *switchFollowCoalescer {
	return &switchFollowCoalescer{
		delay:   delay,
		closeFn: closeFn,
		pending: make(map[string]*switchFollowRequest),
	}
}

// schedule records a selection change for groupName. A change to the member
// already in effect is not a change and schedules nothing.
func (c *switchFollowCoalescer) schedule(groupName, oldMember, newMember string) {
	if groupName == "" || newMember == "" || oldMember == newMember {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if req, ok := c.pending[groupName]; ok {
		req.newMember = newMember
		req.timer.Reset(c.delay)
		return
	}
	req := &switchFollowRequest{oldMember: oldMember, newMember: newMember}
	req.timer = time.AfterFunc(c.delay, func() { c.fire(groupName, req) })
	c.pending[groupName] = req
}

func (c *switchFollowCoalescer) fire(groupName string, req *switchFollowRequest) {
	c.mu.Lock()
	current, ok := c.pending[groupName]
	if !ok || current != req {
		// The entry this timer was created for is gone — a newer request
		// replaced it and carries its own timer.
		c.mu.Unlock()
		return
	}
	delete(c.pending, groupName)
	oldMember, newMember := req.oldMember, req.newMember
	c.mu.Unlock()
	if closed := c.closeFn(groupName, newMember); closed > 0 {
		log.Infoln("[SwitchFollow] %s: selection %s -> %s, closed %d stale connection(s)", groupName, oldMember, newMember, closed)
	}
}

var defaultSwitchFollow = newSwitchFollowCoalescer(switchFollowCoalesceDelay, CloseStaleConnections)

// ScheduleCloseStaleConnections arranges for connections that entered
// through groupName via oldMember to be closed once the group's selection
// has settled on newMember. Callers hook the places where a group's
// effective selection changes: the REST API's manual switch and URLTest's
// automatic fast-node replacement. Config reloads and dashboard delay tests
// deliberately do not call this — a reload rebuilds providers (which closes
// their connections already) and a delay test must not kill user traffic.
func ScheduleCloseStaleConnections(groupName, oldMember, newMember string) {
	defaultSwitchFollow.schedule(groupName, oldMember, newMember)
}
