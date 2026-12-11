package handler

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
)

// maxUDPPayload is the largest UDP payload relayed in one datagram, the same
// limit masque-go applies.
const maxUDPPayload = 1500

// udpLimits are the per-tunnel limits. They are the same settings that apply
// to TCP tunnels: a zero value disables that limit.
type udpLimits struct {
	idle    time.Duration // close the flow after this long without traffic
	maxTime time.Duration // close the flow after this long, whatever its traffic
	limitKB int64         // per-direction rate in KB/s
}

// udpCounts reports the payload bytes relayed in each direction.
type udpCounts struct {
	up, down int64
}

// relayUDP carries UDP payloads between the HTTP/3 request stream and a connected
// UDP socket (RFC 9298, context ID 0). It returns when either side ends, when the
// idle or maximum duration limit is reached, or when ctx is cancelled. It
// closes conn before it returns.
//
// masque-go's ProxyConnectedSocket does the same job but gives no way to count
// bytes or to apply the idle and duration limits, so the relay is done here.
func relayUDP(ctx context.Context, str *http3.Stream, conn *net.UDPConn, lim udpLimits) udpCounts {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer conn.Close()

	// Closing the socket ends the blocking read on the target side.
	go func() {
		<-ctx.Done()
		conn.Close()
	}()

	var lastActive atomic.Int64
	touch := func() { lastActive.Store(time.Now().UnixNano()) }
	touch()

	if lim.maxTime > 0 {
		t := time.AfterFunc(lim.maxTime, cancel)
		defer t.Stop()
	}
	if lim.idle > 0 {
		go func() {
			tick := time.NewTicker(lim.idle / 4)
			defer tick.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
					if time.Since(time.Unix(0, lastActive.Load())) >= lim.idle {
						cancel()
						return
					}
				}
			}
		}()
	}

	var counts udpCounts
	var up, down atomic.Int64

	var wg sync.WaitGroup
	wg.Add(2)

	// Client to target: datagrams from the stream go out on the UDP socket.
	go func() {
		defer wg.Done()
		defer cancel()
		for {
			data, err := str.ReceiveDatagram(ctx)
			if err != nil {
				return
			}
			touch()
			contextID, n, err := quicvarint.Parse(data)
			if err != nil || contextID != 0 {
				// Only UDP payloads (context ID 0) are supported.
				continue
			}
			payload := data[n:]
			if len(payload) > maxUDPPayload {
				continue
			}
			pace(len(payload), lim.limitKB)
			if _, err := conn.Write(payload); err != nil {
				return
			}
			up.Add(int64(len(payload)))
			touch()
		}
	}()

	// Target to client: datagrams from the UDP socket go onto the stream.
	go func() {
		defer wg.Done()
		defer cancel()
		buf := make([]byte, 1+maxUDPPayload)
		buf[0] = 0 // context ID 0: UDP payload
		for {
			n, err := conn.Read(buf[1:])
			if err != nil {
				return
			}
			touch()
			if n > maxUDPPayload {
				continue
			}
			pace(n, lim.limitKB)
			if err := str.SendDatagram(buf[:1+n]); err != nil {
				return
			}
			down.Add(int64(n))
			touch()
		}
	}()

	// The client's request stream is read only to notice when it closes.
	// Capsules other than datagrams are discarded.
	go func() {
		_, _ = io.Copy(io.Discard, str)
		cancel()
	}()

	wg.Wait()
	// Ends the blocked read of the request stream, then the response side.
	str.CancelRead(0)
	str.Close()
	counts.up = up.Load()
	counts.down = down.Load()
	return counts
}

// pace holds the average rate of one direction, as the TCP relay does: n bytes
// take n/rate seconds before they are sent.
func pace(n int, limitKB int64) {
	if limitKB > 0 && n > 0 {
		time.Sleep(time.Duration(n) * time.Second / time.Duration(limitKB*1024))
	}
}
