//go:build with_ebpf && (linux || android)

package route

import (
	"encoding/json"
	"testing"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
)

// /ebpf/health follows the same controller authentication as its sibling
// routes, serves an (empty) inbounds array when no eBPF inbound is
// active, and -- unlike /ebpf -- does not take the inspection lock, so
// it stays available while a detailed inspection is in progress.
func TestEBPFHealthRoute(t *testing.T) {
	handler := router(false, "health-secret", "", Cors{})

	request := httptest.NewRequest(http.MethodGet, "/ebpf/health", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want %d", response.Code, http.StatusUnauthorized)
	}

	ebpfInspectionAccess.Lock()
	defer ebpfInspectionAccess.Unlock()

	request = httptest.NewRequest(http.MethodGet, "/ebpf/health", nil)
	request.Header.Set("Authorization", "Bearer health-secret")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d (the health snapshot must not wait for the inspection lock)", response.Code, http.StatusOK)
	}
	var result struct {
		Inbounds []json.RawMessage `json:"inbounds"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Inbounds == nil {
		t.Fatal("empty active inbounds must be an array")
	}
}
