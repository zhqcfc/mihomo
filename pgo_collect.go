//go:build pgo_collect

package main

import (
	"fmt"
	"net/http"
	_ "net/http/pprof"
	"os"
)

// Rig-only CPU-profile endpoint used to collect the PGO profile
// (round 3, C4). This file is compiled only under the pgo_collect
// build tag, which build.sh never sets, so production builds contain
// neither this listener nor net/http/pprof. The profile is captured
// from a host rig build under the representative workload in
// ~/workspace/kernel-build/memtest/pgo/ and saved as default.pgo
// next to this file; rebuilds then pick it up automatically
// (-pgo=auto). Re-collect when the workload shape changes materially
// or the gain silently decays.
func init() {
	go func() {
		fmt.Fprintln(os.Stderr, "pgo_collect: serving net/http/pprof on 127.0.0.1:6060")
		_ = http.ListenAndServe("127.0.0.1:6060", nil)
	}()
}
