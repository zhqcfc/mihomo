package dns

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	D "github.com/miekg/dns"
)

// scriptedDNSClient is a dnsClient with an engineered latency and outcome,
// used to measure the staggered fan-out in batchExchange.
type scriptedDNSClient struct {
	addr    string
	latency time.Duration
	fail    bool
	servfail bool
	calls   atomic.Int64
}

func (c *scriptedDNSClient) Address() string { return c.addr }
func (c *scriptedDNSClient) ResetConnection() {}

func (c *scriptedDNSClient) ExchangeContext(ctx context.Context, m *D.Msg) (*D.Msg, error) {
	c.calls.Add(1)
	if c.latency > 0 {
		select {
		case <-time.After(c.latency):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if c.fail {
		return nil, errors.New("scripted failure")
	}
	resp := new(D.Msg)
	resp.SetReply(m)
	if c.servfail {
		resp.Rcode = D.RcodeServerFailure
	}
	return resp, nil
}

func testQueryMsg() *D.Msg {
	m := new(D.Msg)
	m.SetQuestion("example.test.", D.TypeA)
	return m
}

func totalCalls(clients []*scriptedDNSClient) int64 {
	var n int64
	for _, c := range clients {
		n += c.calls.Load()
	}
	return n
}

// With four healthy fast endpoints, only the leading wave of two is ever
// queried and the answer latency is the leaders' latency.
func TestBatchExchangeStaggerHealthyLeaders(t *testing.T) {
	clients := make([]*scriptedDNSClient, 4)
	dnsClients := make([]dnsClient, 4)
	for i := range clients {
		clients[i] = &scriptedDNSClient{addr: fmt.Sprintf("fast-%d", i), latency: 20 * time.Millisecond}
		dnsClients[i] = clients[i]
	}
	start := time.Now()
	msg, _, err := batchExchange(context.Background(), dnsClients, testQueryMsg())
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("batchExchange error: %v", err)
	}
	if msg == nil {
		t.Fatal("batchExchange returned no message")
	}
	if got := totalCalls(clients); got != 2 {
		t.Fatalf("queried %d endpoints, want only the leading wave of 2", got)
	}
	if elapsed > 200*time.Millisecond {
		t.Fatalf("healthy-leader latency = %v, want roughly the leaders' 20ms", elapsed)
	}
}

// When the leading wave is slow, the stagger fires the remaining
// endpoints and the fastest overall answer wins.
func TestBatchExchangeStaggerSlowLeaders(t *testing.T) {
	// Rotations of [slow, slow, fast, fast] can lead with both slow
	// clients; the stagger must still rescue the query via the fast pair.
	clients := []*scriptedDNSClient{
		{addr: "slow-0", latency: 10 * time.Second},
		{addr: "slow-1", latency: 10 * time.Second},
		{addr: "fast-0", latency: 10 * time.Millisecond},
		{addr: "fast-1", latency: 10 * time.Millisecond},
	}
	dnsClients := make([]dnsClient, 4)
	for i := range clients {
		dnsClients[i] = clients[i]
	}
	start := time.Now()
	_, _, err := batchExchange(context.Background(), dnsClients, testQueryMsg())
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("batchExchange error: %v", err)
	}
	if elapsed > dnsStaggerDelay+2*time.Second {
		t.Fatalf("slow-leader latency = %v, want the stagger plus the fast pair's latency", elapsed)
	}
}

// A leading wave that fails outright fans out immediately, without
// waiting for the stagger delay.
func TestBatchExchangeStaggerFailedWaveFansOutImmediately(t *testing.T) {
	clients := []*scriptedDNSClient{
		{addr: "fail-0", latency: time.Millisecond, fail: true},
		{addr: "fail-1", latency: time.Millisecond, fail: true},
		{addr: "ok-0", latency: 10 * time.Millisecond},
		{addr: "ok-1", latency: 10 * time.Millisecond},
	}
	dnsClients := make([]dnsClient, 4)
	for i := range clients {
		dnsClients[i] = clients[i]
	}
	// Every rotation leads with at least one failing client; rotations
	// leading with both failures must fan out at once, rotations leading
	// mixed still answer from the healthy leader. Run several queries to
	// exercise rotations; all must succeed quickly.
	for i := 0; i < 4; i++ {
		start := time.Now()
		_, _, err := batchExchange(context.Background(), dnsClients, testQueryMsg())
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("query %d error: %v", i, err)
		}
		if elapsed > dnsStaggerDelay {
			t.Fatalf("query %d took %v; a failed wave must not wait out the stagger", i, elapsed)
		}
	}
}

// All endpoints failing yields the all-failed error, and a SERVFAIL
// answer counts as a failure, exactly as before the stagger.
func TestBatchExchangeAllFailAndServfail(t *testing.T) {
	clients := []*scriptedDNSClient{
		{addr: "fail-0", latency: time.Millisecond, fail: true},
		{addr: "fail-1", latency: time.Millisecond, fail: true},
		{addr: "fail-2", latency: time.Millisecond, fail: true},
		{addr: "fail-3", latency: time.Millisecond, fail: true},
	}
	dnsClients := make([]dnsClient, 4)
	for i := range clients {
		dnsClients[i] = clients[i]
	}
	_, _, err := batchExchange(context.Background(), dnsClients, testQueryMsg())
	if err == nil || err.Error() == "" {
		t.Fatal("all-fail must return an error")
	}
	if got := totalCalls(clients); got != 4 {
		t.Fatalf("all-fail queried %d endpoints, want all 4", got)
	}

	servfail := []*scriptedDNSClient{
		{addr: "sf-0", latency: time.Millisecond, servfail: true},
		{addr: "sf-1", latency: time.Millisecond, servfail: true},
	}
	sfClients := make([]dnsClient, 2)
	for i := range servfail {
		sfClients[i] = servfail[i]
	}
	_, _, err = batchExchange(context.Background(), sfClients, testQueryMsg())
	if err == nil {
		t.Fatal("SERVFAIL from every endpoint must return an error")
	}
}
