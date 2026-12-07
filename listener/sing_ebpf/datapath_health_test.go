//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"testing"
	"time"
)

// The snapshot records every cycle, not only the ones that emit a line:
// a clean cycle is what "healthy" looks like to a consumer of
// /ebpf/health, and the emitted counts separate history from the last
// window's state.
func TestDatapathReporterSnapshotRecordsCyclesAndLevels(t *testing.T) {
	var emitted []datapathReportLevel
	reporter := newDatapathReporter(
		&scriptedDatapathStatSource{script: [][]datapathStatReading{
			{reading(datapathStatTCListenerSocketMissing, 40)},  // moves, info
			{reading(datapathStatTCListenerSocketMissing, 40)},  // quiet
			{reading(datapathStatTCListenerSocketMissing, 190)}, // delta 150 > heavy, warn
		}},
		func(level datapathReportLevel, message string) { emitted = append(emitted, level) },
	)

	if snapshot := reporter.Snapshot(); snapshot.LastLevel != "none" {
		t.Fatalf("before any cycle LastLevel = %q, want none", snapshot.LastLevel)
	}

	reporter.report()
	snapshot := reporter.Snapshot()
	if snapshot.LastLevel != "info" {
		t.Fatalf("after a moving cycle LastLevel = %q, want info", snapshot.LastLevel)
	}
	if snapshot.Emitted["info"] != 1 || len(snapshot.Counters) != 1 ||
		snapshot.Counters[0].Name != "tc_listener_socket_missing" ||
		snapshot.Counters[0].Delta != 40 || snapshot.Counters[0].Total != 40 {
		t.Fatalf("snapshot after first cycle = %+v", snapshot)
	}

	reporter.report()
	snapshot = reporter.Snapshot()
	if snapshot.LastLevel != "ok" {
		t.Fatalf("after a quiet cycle LastLevel = %q, want ok", snapshot.LastLevel)
	}
	if snapshot.Counters[0].Delta != 0 || snapshot.Counters[0].Total != 40 {
		t.Fatalf("quiet cycle counters = %+v", snapshot.Counters)
	}

	reporter.report()
	snapshot = reporter.Snapshot()
	if snapshot.LastLevel != "warn" || snapshot.Emitted["warn"] != 1 || snapshot.Emitted["info"] != 1 {
		t.Fatalf("after a heavy cycle snapshot = %+v", snapshot)
	}
	if snapshot.Counters[0].Delta != 150 || snapshot.Counters[0].Total != 190 {
		t.Fatalf("heavy cycle counters = %+v", snapshot.Counters)
	}
	if len(emitted) != 2 {
		t.Fatalf("emitted %d lines, want 2 (the quiet cycle emits none)", len(emitted))
	}
}

// The interface health record folds outcomes per component: recoverable
// rounds accumulate, a settle after an outstanding failure counts one
// recovery, and Unknown leaves a component untouched.
func TestTCInterfaceHealthRecordsRoundsAndRecoveries(t *testing.T) {
	monitor := &tcInterfaceMonitor{}
	now := time.Now()

	monitor.recordTCRound(tcUpdateOutcome{
		sharedRewrite: tcSharedRewriteRecoverable,
		general:       tcSharedRewriteSettled,
	}, now)
	monitor.recordTCRound(tcUpdateOutcome{
		sharedRewrite: tcSharedRewriteRecoverable,
		general:       tcSharedRewriteUnknown,
	}, now.Add(time.Second))
	monitor.recordTCRound(tcUpdateOutcome{
		sharedRewrite: tcSharedRewriteSettled,
		general:       tcSharedRewriteUnknown,
	}, now.Add(2*time.Second))

	snapshot := monitor.healthSnapshot()
	if snapshot.Rounds != 3 {
		t.Fatalf("rounds = %d, want 3", snapshot.Rounds)
	}
	if !snapshot.LastRoundAt.Equal(now.Add(2 * time.Second)) {
		t.Fatalf("last round at %v", snapshot.LastRoundAt)
	}
	shared := snapshot.Components[tcRetryComponentSharedRewrite]
	if shared.RecoverableRounds != 2 || shared.Recoveries != 1 || shared.Outstanding {
		t.Fatalf("shared component = %+v, want 2 recoverable rounds, 1 recovery, settled", shared)
	}
	general := snapshot.Components[tcRetryComponentGeneral]
	if general.RecoverableRounds != 0 || general.Recoveries != 0 || general.Outstanding {
		t.Fatalf("general component = %+v, want untouched (settled once, then unknown)", general)
	}

	deadline := now.Add(30 * time.Second)
	monitor.recordTCRetrySchedule(deadline)
	if got := monitor.healthSnapshot().NextRetryAt; !got.Equal(deadline) {
		t.Fatalf("next retry at %v, want %v", got, deadline)
	}
	monitor.recordTCRetrySchedule(time.Time{})
	if got := monitor.healthSnapshot().NextRetryAt; !got.IsZero() {
		t.Fatalf("disarm must clear the deadline, got %v", got)
	}
}
