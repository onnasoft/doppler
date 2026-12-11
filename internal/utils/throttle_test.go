package utils

import (
	"io"
	"sync"
	"testing"
	"time"
)

// Two tunnels of the same user share one limit: together they get the rate,
// not the rate each. A per-tunnel limit would finish both in about a second.
func TestSharedThrottleSplitsRateBetweenTunnels(t *testing.T) {
	th, release := AcquireThrottle("user:test-split", 100) // 100 KB/s per direction
	defer release()

	const size = 100 * 1024
	var wg sync.WaitGroup
	finished := make([]time.Time, 2)
	start := time.Now()
	for i := range 2 {
		proxyA, peerA, proxyB, peerB := tcpPair(t)
		go Relay(proxyA, proxyB, 0, th, 0)
		go func() { peerA.Write(make([]byte, size)) }()
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			io.ReadFull(peerB, make([]byte, size))
			finished[i] = time.Now()
		}(i)
	}
	wg.Wait()

	total := time.Since(start)
	// 200 KB at 100 KB/s is about 1.7 s, less the first free chunk.
	if total < 1500*time.Millisecond {
		t.Fatalf("two tunnels finished in %v; the limit is not shared", total)
	}
	// Both tunnels take turns, so they finish close together.
	gap := finished[0].Sub(finished[1])
	if gap < 0 {
		gap = -gap
	}
	if gap > 500*time.Millisecond {
		t.Errorf("tunnels finished %v apart; one got the rate while the other waited", gap)
	}
}

// Releasing every tunnel forgets the throttle, so the next tunnel starts fresh.
func TestAcquireThrottleIsReleasedWithLastTunnel(t *testing.T) {
	a, releaseA := AcquireThrottle("user:test-release", 10)
	b, releaseB := AcquireThrottle("user:test-release", 10)
	if a != b {
		t.Fatal("tunnels of one user must share the throttle")
	}
	releaseA()
	releaseB()
	releaseB() // a second release must not go negative

	c, releaseC := AcquireThrottle("user:test-release", 10)
	defer releaseC()
	if c == a {
		t.Error("throttle was kept after its last tunnel closed")
	}
}

// A limit of 0 means no limit: there is no throttle to share.
func TestAcquireThrottleZeroIsUnlimited(t *testing.T) {
	th, release := AcquireThrottle("user:test-zero", 0)
	defer release()
	if th != nil {
		t.Fatal("limit 0 must not create a throttle")
	}
	start := time.Now()
	th.WaitUp(1 << 20) // nil throttle: no wait
	th.WaitDown(1 << 20)
	if time.Since(start) > 100*time.Millisecond {
		t.Error("nil throttle waited")
	}
}

// Two different users each get their own limit: one user's downloads do not
// slow another user down. Each user alone finishes in about one second.
func TestThrottleIsSeparatePerUser(t *testing.T) {
	alice, releaseAlice := AcquireThrottle("user:alice-sep", 100) // 100 KB/s
	defer releaseAlice()
	bob, releaseBob := AcquireThrottle("user:bob-sep", 100)
	defer releaseBob()
	if alice == bob {
		t.Fatal("different users must not share a throttle")
	}

	const size = 100 * 1024
	var wg sync.WaitGroup
	start := time.Now()
	for _, th := range []*Throttle{alice, bob} {
		proxyA, peerA, proxyB, peerB := tcpPair(t)
		go Relay(proxyA, proxyB, 0, th, 0)
		go func() { peerA.Write(make([]byte, size)) }()
		wg.Add(1)
		go func() {
			defer wg.Done()
			io.ReadFull(peerB, make([]byte, size))
		}()
	}
	wg.Wait()

	// Shared, the two 100 KB downloads would take about 2 s. Separate, they run
	// side by side and take about 1 s.
	if total := time.Since(start); total > 1500*time.Millisecond {
		t.Fatalf("users were slowed by each other: %v for two separate 100 KB downloads", total)
	}
}
