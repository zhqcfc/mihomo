package smart

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/metacubex/bbolt"
	"github.com/stretchr/testify/require"
)

func TestBlendSmartWeight(t *testing.T) {
	cases := []struct {
		name         string
		localWeight  float64
		localSamples int64
		priorWeight  float64
		priorSamples float64
		wantWeight   float64
		wantEligible bool
	}{
		// Warm local evidence is never touched by the prior.
		{"warm ignores prior", 0.5, 8, 0.95, 100, 0.5, true},
		{"warm without weight stays out", 0, 20, 0.95, 100, 0, false},
		// No prior: exactly the standing rule.
		{"cold, no prior, weighted", 0.6, 3, 0, 0, 0.6, true},
		{"cold, no prior, weightless", 0, 3, 0, 0, 0, false},
		// Prior-only admission needs discount*samples >= MinSampleCount:
		// 0.25 * 8 = 2 admits, 0.25 * 4 = 1 does not.
		{"prior only, enough evidence", 0, 0, 0.85, 8, 0.85, true},
		{"prior only, thin evidence", 0, 0, 0.85, 4, 0.85, false},
		// A cold weighted node blends toward the prior: local 2 samples
		// at 0.4, prior 40 at 0.8 -> priorEff = 0.25*40*0.75 = 7.5,
		// blended = (0.4*2 + 0.8*7.5) / 9.5.
		{"cold blends toward prior", 0.4, 2, 0.8, 40, (0.4*2 + 0.8*7.5) / 9.5, true},
		// The taper shrinks the prior as local samples grow: local 6,
		// prior 40 -> priorEff = 0.25*40*0.25 = 2.5.
		{"taper at 6 local samples", 0.4, 6, 0.8, 40, (0.4*6 + 0.8*2.5) / 8.5, true},
		// A weightless cold node with some local samples still needs the
		// effective count to clear the gate: 1 local + 0.25*8*0.875 =
		// 2.75 effective, blended = prior weight diluted by the local
		// zero: (0*1 + 0.8*1.75)/2.75.
		{"weightless with local samples", 0, 1, 0.8, 8, (0.8 * 1.75) / 2.75, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			weight, eligible := blendSmartWeight(tc.localWeight, tc.localSamples, tc.priorWeight, tc.priorSamples)
			require.InDelta(t, tc.wantWeight, weight, 1e-9)
			require.Equal(t, tc.wantEligible, eligible)
		})
	}
}

func seedSmartRecord(t *testing.T, store *Store, group, config, target, node string, record StatsRecord) {
	t.Helper()
	data, err := json.Marshal(record)
	require.NoError(t, err)
	store.AppendToGlobalQueue(StoreOperation{
		Type: OpSaveStats, Group: group, Config: config, Target: target, Node: node, Data: data,
	})
}

func newPriorTestStore(t *testing.T) *Store {
	t.Helper()
	testDB, err := bbolt.Open(filepath.Join(t.TempDir(), "prior.db"), 0o600, nil)
	require.NoError(t, err)
	t.Cleanup(func() { testDB.Close() })
	return NewStore(testDB)
}

// The candidate-5 A/B, at store level. Group A is driven hard on a
// target where the low-latency node is lossy (weight 0.45) and the
// slower node is steady (weight 0.85). Group B never carried the
// target. Delay order alone would put the lossy node first; the prior
// must let B rank the steady node first, and with the prior disabled
// (discount 0) B must have no ranking at all -- the production
// delay-fallback situation.
func TestSmartPriorSeedingAcrossGroups(t *testing.T) {
	store := newPriorTestStore(t)
	const config = "prior-ab-config"
	const target = "*.prior-ab.test"
	now := time.Now().Unix()

	seedSmartRecord(t, store, "group-a", config, target, "steady", StatsRecord{
		Success: 40, Latency: 120, LastUsed: now,
		Weights: map[string]float64{WeightTypeTCP: 0.85},
	})
	seedSmartRecord(t, store, "group-a", config, target, "lossy", StatsRecord{
		Success: 25, Failure: 15, Latency: 20, LastUsed: now,
		Weights: map[string]float64{WeightTypeTCP: 0.45},
	})
	store.FlushQueue(true)

	savedDiscount := smartPriorDiscount
	defer func() { smartPriorDiscount = savedDiscount }()

	// Control: no prior, no local evidence -> no weighted ranking.
	smartPriorDiscount = 0
	_, _, err := store.GetBestProxyForTarget("group-b", config, target, false)
	require.Error(t, err, "control: an undriven group must have no weighted ranking without the prior")

	// Treatment: the prior seeds group B with group A's experience.
	smartPriorDiscount = 0.25
	names, weights, err := store.GetBestProxyForTarget("group-b", config, target, false)
	require.NoError(t, err)
	require.Equal(t, []string{"steady", "lossy"}, names,
		"the prior must rank the steady node above the faster lossy one")
	require.InDelta(t, 0.85, weights[0], 0.05)
	require.InDelta(t, 0.45, weights[1], 0.05)

	// UDP is a separate weight type: TCP evidence must not seed it.
	_, _, err = store.GetBestProxyForTarget("group-b", config, target, true)
	require.Error(t, err, "TCP evidence must not seed UDP rankings")

	// Thin cross-group evidence does not seed: 4 samples at a 0.25
	// discount are 1 effective sample, below DefaultMinSampleCount.
	const thinTarget = "*.prior-thin.test"
	seedSmartRecord(t, store, "group-a", config, thinTarget, "steady", StatsRecord{
		Success: 4, LastUsed: now,
		Weights: map[string]float64{WeightTypeTCP: 0.9},
	})
	store.FlushQueue(true)
	_, _, err = store.GetBestProxyForTarget("group-b", config, thinTarget, false)
	require.Error(t, err, "4 samples elsewhere must not seed a group at discount 0.25")

	// A warm group ranks purely on its own evidence: group C's local
	// weights survive even though group A's prior disagrees on order.
	const warmTarget = "*.prior-warm.test"
	seedSmartRecord(t, store, "group-a", config, warmTarget, "steady", StatsRecord{
		Success: 40, LastUsed: now,
		Weights: map[string]float64{WeightTypeTCP: 0.85},
	})
	seedSmartRecord(t, store, "group-c", config, warmTarget, "steady", StatsRecord{
		Success: 3, Failure: 9, LastUsed: now,
		Weights: map[string]float64{WeightTypeTCP: 0.3},
	})
	seedSmartRecord(t, store, "group-c", config, warmTarget, "lossy", StatsRecord{
		Success: 12, LastUsed: now,
		Weights: map[string]float64{WeightTypeTCP: 0.7},
	})
	store.FlushQueue(true)
	names, weights, err = store.GetBestProxyForTarget("group-c", config, warmTarget, false)
	require.NoError(t, err)
	require.Equal(t, []string{"lossy", "steady"}, names,
		"a warm node (12 local samples) must rank on local evidence alone")
	require.InDelta(t, 0.7, weights[0], 0.05)
}
