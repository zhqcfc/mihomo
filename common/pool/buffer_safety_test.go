package pool

import "testing"

// TestUDPBufferSizeNeverShrinks pins the fork's C5 safety invariant:
// every UDP read path sizes its datagram buffer from UDPBufferSize,
// and an undersized buffer truncates datagrams silently, so no build
// variant may take it below the standard 16 KiB. It runs under every
// tag set; the with_low_memory variant in particular must keep the
// value (see buffer_low_memory.go for why).
func TestUDPBufferSizeNeverShrinks(t *testing.T) {
	if UDPBufferSize < 16*1024 {
		t.Fatalf("UDPBufferSize=%d would truncate datagrams larger than the buffer; want at least %d", UDPBufferSize, 16*1024)
	}
}
