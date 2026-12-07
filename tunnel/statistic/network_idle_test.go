package statistic

import (
	"testing"
	"time"
)

// TestManagerNetworkIdle covers the C2 idle evaluation behind the
// power.BackgroundState idle source: the core is idle only with no
// tracked connections and no moved bytes for networkIdleThreshold.
func TestManagerNetworkIdle(t *testing.T) {
	manager := &Manager{pid: -1, memoryUpdated: time.Now()}
	now := time.Now()

	if manager.networkIdle(now) {
		t.Fatal("a manager that never saw traffic must not report idle")
	}

	manager.lastTraffic.Store(now.UnixNano())
	if manager.networkIdle(now) {
		t.Fatal("traffic just moved: must not report idle")
	}

	stale := now.Add(-2 * networkIdleThreshold)
	manager.lastTraffic.Store(stale.UnixNano())
	if !manager.networkIdle(now) {
		t.Fatal("no connections and no bytes for twice the threshold: must report idle")
	}

	manager.connections.Store("conn", summaryOnlyTracker{})
	if manager.networkIdle(now) {
		t.Fatal("a tracked connection must suppress the idle report")
	}
	manager.connections.Delete("conn")
	if !manager.networkIdle(now) {
		t.Fatal("idle again once the last connection leaves")
	}
}
