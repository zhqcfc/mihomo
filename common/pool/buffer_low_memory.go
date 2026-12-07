//go:build with_low_memory

package pool

const (
	// RelayBufferSize using for tcp
	// io.Copy default buffer size is 32 KiB
	RelayBufferSize = 16 * 1024

	// UDPBufferSize using for udp
	// Most UDPs are smaller than the MTU, and the TUN's MTU
	// set to 9000, so the UDP Buffer size set to 16Kib
	//
	// Fork deviation from upstream's low-memory value (8 KiB): the
	// UDP read paths (common/net/packet's WaitReadFrom, the tproxy
	// and tunnel UDP listeners, the resolver relay) read a datagram
	// into one pooled buffer of exactly this size, and the kernel
	// discards whatever does not fit — an 8 KiB buffer silently
	// truncates any larger datagram (a TUN-MTU-9000 path can carry
	// ~9 KiB). The relay shrink above is where the per-connection
	// saving is; the UDP buffer stays at the standard size. Pinned
	// by TestUDPBufferSizeNeverShrinks in this package.
	UDPBufferSize = 16 * 1024
)
