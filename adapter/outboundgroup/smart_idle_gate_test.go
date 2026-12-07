package outboundgroup

import (
	"testing"
	"time"
)

// TestSmartIdleGateSkipsWithoutTraffic covers the C1 traffic-idle gate
// on Smart maintenance tasks: the first scheduled run always executes,
// later runs skip while the group has carried no traffic within
// hostRecoveryActiveWindow, traffic re-opens the gate, and ageing the
// last traffic beyond the window closes it again.
func TestSmartIdleGateSkipsWithoutTraffic(t *testing.T) {
	s := &Smart{GroupBase: NewGroupBase(GroupBaseOption{Name: "idle-gate-test"})}
	runs := 0
	gated := s.idleGatedTask("test task", func() { runs++ })

	gated()
	if runs != 1 {
		t.Fatalf("first run did not execute: runs=%d, want 1", runs)
	}
	gated()
	gated()
	if runs != 1 {
		t.Fatalf("runs without traffic were not skipped: runs=%d, want 1", runs)
	}

	s.markTrafficActivity()
	gated()
	if runs != 2 {
		t.Fatalf("run after traffic did not execute: runs=%d, want 2", runs)
	}

	s.lastTrafficActivity.Store(time.Now().Add(-2 * hostRecoveryActiveWindow).UnixNano())
	gated()
	if runs != 2 {
		t.Fatalf("run after the traffic window expired was not skipped: runs=%d, want 2", runs)
	}
}
