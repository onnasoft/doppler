package utils

import (
	"sync"
	"time"
)

// Throttle is the bandwidth limit of one identity: a user when logins are
// enabled, otherwise the client IP. Every tunnel of that identity shares it,
// so two downloads of the same user together get the limit, not each one.
// There is one limit per direction.
type Throttle struct {
	up, down pacer
	refs     int
}

// pacer spreads traffic over time. Each chunk takes the next free slot in
// the rate, so concurrent tunnels take turns instead of each getting the full rate.
type pacer struct {
	mu   sync.Mutex
	rate int64     // bytes per second; 0 = no limit
	next time.Time // when the rate is next free
}

func (p *pacer) wait(n int) {
	p.mu.Lock()
	if p.rate <= 0 || n <= 0 {
		p.mu.Unlock()
		return
	}
	// The chunk occupies the rate from its slot start until its slot end, and
	// it is sent when its slot ends. Chunks of concurrent tunnels queue in order.
	begin := p.next
	if now := time.Now(); begin.Before(now) {
		begin = now
	}
	end := begin.Add(time.Duration(n) * time.Second / time.Duration(p.rate))
	p.next = end
	p.mu.Unlock()
	if d := time.Until(end); d > 0 {
		time.Sleep(d)
	}
}

func (p *pacer) setRate(bytesPerSecond int64) {
	p.mu.Lock()
	p.rate = bytesPerSecond
	p.mu.Unlock()
}

// NewThrottle returns a throttle with limitKB KB/s per direction. limitKB <= 0
// means no limit. It is not shared; use AcquireThrottle for tunnels.
func NewThrottle(limitKB int64) *Throttle {
	t := &Throttle{}
	t.setLimit(limitKB)
	return t
}

func (t *Throttle) setLimit(limitKB int64) {
	var r int64
	if limitKB > 0 {
		r = limitKB * 1024
	}
	t.up.setRate(r)
	t.down.setRate(r)
}

// WaitUp blocks until n bytes may be sent from the client towards the target.
// It is safe on a nil throttle, which means no limit.
func (t *Throttle) WaitUp(n int) {
	if t != nil {
		t.up.wait(n)
	}
}

// WaitDown blocks until n bytes may be sent from the target towards the client.
// It is safe on a nil throttle, which means no limit.
func (t *Throttle) WaitDown(n int) {
	if t != nil {
		t.down.wait(n)
	}
}

var throttles = struct {
	sync.Mutex
	byKey map[string]*Throttle
}{byKey: make(map[string]*Throttle)}

// AcquireThrottle returns the shared throttle for key, creating it if needed,
// and a release function to call when the tunnel closes. The throttle is
// forgotten after its last tunnel is released. A limit change from the
// configuration is applied to the throttles in use. When limitKB <= 0 the
// result is nil and release does nothing.
func AcquireThrottle(key string, limitKB int64) (*Throttle, func()) {
	if limitKB <= 0 {
		return nil, func() {}
	}
	throttles.Lock()
	defer throttles.Unlock()
	t := throttles.byKey[key]
	if t == nil {
		t = NewThrottle(limitKB)
		throttles.byKey[key] = t
	} else {
		t.setLimit(limitKB)
	}
	t.refs++
	var once sync.Once
	return t, func() {
		once.Do(func() {
			throttles.Lock()
			defer throttles.Unlock()
			t.refs--
			if t.refs == 0 {
				delete(throttles.byKey, key)
			}
		})
	}
}
