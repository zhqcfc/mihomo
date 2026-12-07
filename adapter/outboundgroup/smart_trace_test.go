package outboundgroup

import (
	"strings"
	"testing"
	"time"

	"github.com/metacubex/bbolt"
	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/observable"
	"github.com/metacubex/mihomo/component/smart"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

// readUntilMarker collects log payloads until the marker event arrives.
// The log bus keeps feed order and everything the code under test logged
// was published before the marker is, so reaching the marker settles what
// was (and was not) emitted, without timeouts.
func readUntilMarker(t *testing.T, sub observable.Subscription[log.Event], marker string) []string {
	t.Helper()
	var payloads []string
	timeout := time.After(10 * time.Second)
	for {
		select {
		case event, ok := <-sub:
			if !ok {
				t.Fatal("log subscription closed before the marker arrived")
			}
			if event.Payload == marker {
				return payloads
			}
			payloads = append(payloads, event.Payload)
		case <-timeout:
			t.Fatal("timed out waiting for the log marker")
		}
	}
}

func traceTestSmart(t *testing.T) *Smart {
	t.Helper()
	db, err := bbolt.Open(t.TempDir()+"/smart.db", 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return &Smart{
		GroupBase:  NewGroupBase(GroupBaseOption{Name: "trace-test"}),
		store:      smart.NewStore(db),
		exitWatch:  smart.NewExitWatcher(smart.ExitWatcherOptions{Name: "trace-test", Config: "test"}),
		testUrl:    testUrl,
		configName: "test",
	}
}

func traceMetadata() *C.Metadata {
	md := request("user", "example.test")
	md.SmartTarget = "*.example.test"
	return md
}

// At debug level the trace emits exactly one line carrying group, target,
// chosen node, weight, delay and source.
func TestSmartTraceSelectionEmitsAtDebug(t *testing.T) {
	s := traceTestSmart(t)
	node := &filterOrderProxy{Proxy: adapter.NewProxy(outbound.NewDirect()), name: "node-a"}

	sub := log.Subscribe()
	defer log.UnSubscribe(sub)

	s.traceSelection(traceMetadata(), node, selectionHead{source: "weighted", weight: 0.83})

	const marker = "[test] trace marker"
	log.Debugln(marker)
	var traceLines []string
	for _, payload := range readUntilMarker(t, sub, marker) {
		if strings.Contains(payload, "[Smart] select") {
			traceLines = append(traceLines, payload)
		}
	}
	if len(traceLines) != 1 {
		t.Fatalf("got %d trace lines, want exactly 1: %q", len(traceLines), traceLines)
	}
	line := traceLines[0]
	for _, want := range []string{
		"group=trace-test", "target=*.example.test", "node=node-a",
		"weight=0.8300", "delay=", "source=weighted",
	} {
		if !strings.Contains(line, want) {
			t.Fatalf("trace line %q missing %q", line, want)
		}
	}
}

// At info level with no debug subscriber the trace emits nothing: the
// DebugEnabled guard returns before any formatting or publishing.
func TestSmartTraceSelectionSilentAtInfo(t *testing.T) {
	s := traceTestSmart(t)
	node := &filterOrderProxy{Proxy: adapter.NewProxy(outbound.NewDirect()), name: "node-a"}

	oldLevel := log.Level()
	log.SetLevel(log.INFO)
	defer log.SetLevel(oldLevel)
	if log.DebugEnabled() {
		t.Skip("another debug consumer is active in this test process")
	}

	s.traceSelection(traceMetadata(), node, selectionHead{source: "weighted", weight: 0.83})

	sub := log.Subscribe()
	defer log.UnSubscribe(sub)
	const marker = "[test] trace marker"
	log.Debugln(marker)
	for _, payload := range readUntilMarker(t, sub, marker) {
		if strings.Contains(payload, "[Smart] select") {
			t.Fatalf("trace line emitted at info level: %q", payload)
		}
	}
}

// filterProxies reports how its head candidate was chosen: the learned
// ranking, a stored pin list, or delay-order padding.
func TestFilterProxiesHeadProvenance(t *testing.T) {
	s := traceTestSmart(t)
	mk := func(name string) C.Proxy {
		return &filterOrderProxy{Proxy: adapter.NewProxy(outbound.NewDirect()), name: name}
	}
	all := []C.Proxy{mk("node-00"), mk("node-01"), mk("node-02")}

	_, _, head := s.filterProxies(request("user", "example.test"), "*.example.test",
		[]string{"node-00", "node-01"}, []float64{0.9, 0.8}, all, 2, false)
	if head.source != "weighted" || head.weight != 0.9 {
		t.Fatalf("weighted head = %+v, want source=weighted weight=0.9", head)
	}

	_, _, head = s.filterProxies(request("user", "example.test"), "*.example.test",
		[]string{"node-01"}, nil, all, 2, false)
	if head.source != "pin" {
		t.Fatalf("pin head = %+v, want source=pin", head)
	}

	_, _, head = s.filterProxies(request("user", "example.test"), "*.example.test",
		nil, nil, all, 2, false)
	if head.source != "delay" {
		t.Fatalf("delay head = %+v, want source=delay", head)
	}
}
