package quic

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/israce"
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/udp"

	"github.com/stretchr/testify/require"
)

func TestReceivedPacketQueue(t *testing.T) {
	h1 := &pathReceiver{id: 1}
	h2 := &pathReceiver{id: 2}
	var q receivedPacketQueue
	q.Init(h1)

	push := func(data string, source *pathReceiver) {
		t.Helper()
		require.True(t, q.Push(receivedPacket{data: []byte(data)}, source))
	}
	requirePop := func(data string, path pathID) {
		t.Helper()
		p, id, ok := q.Pop()
		require.True(t, ok)
		require.Equal(t, data, string(p.data))
		require.Equal(t, path, id)
	}

	// packets received on other paths are returned first, with their path ID
	push("a", h1)
	push("b", h2)
	requirePop("b", 2)
	requirePop("a", activePathID)
	require.True(t, q.Empty())

	// switching paths moves the packets of the old path to the side queue
	push("c", h1)
	push("d", h2)
	require.Same(t, h1, q.SwapActive(h2))
	push("e", h2)
	push("f", h1)
	requirePop("d", activePathID) // received on the new path before the switch
	requirePop("c", 1)
	requirePop("f", 1)
	requirePop("e", activePathID)

	// switching to the active path doesn't move any packets
	push("g", h2)
	require.Same(t, h2, q.SwapActive(h2))
	push("h", h1)
	requirePop("h", 1)
	requirePop("g", activePathID)
	require.True(t, q.Empty())
}

func TestReceivedPacketQueueLimits(t *testing.T) {
	h1 := &pathReceiver{id: 1}
	h2 := &pathReceiver{id: 2}
	var q receivedPacketQueue
	q.Init(h1)

	// the main and the side queue have their own limit
	for _, h := range []*pathReceiver{h1, h2} {
		for range maxConnUnprocessedPackets {
			require.True(t, q.Push(receivedPacket{}, h))
		}
		require.False(t, q.Push(receivedPacket{}, h))
	}

	// switching paths moves all packets, ignoring the limit of the side queue
	q.SwapActive(h2)
	var n int
	for !q.Empty() {
		q.Pop()
		n++
	}
	require.Equal(t, 2*maxConnUnprocessedPackets, n)
}

func TestReceivedPacketQueueClear(t *testing.T) {
	h1 := &pathReceiver{id: 1}
	h2 := &pathReceiver{id: 2}
	var q receivedPacketQueue
	q.Init(h1)

	require.True(t, q.Push(receivedPacket{data: []byte("foo"), buffer: udp.GetPacketBuffer()}, h1))
	require.True(t, q.Push(receivedPacket{data: []byte("bar"), buffer: udp.GetPacketBuffer()}, h2))
	q.Clear()
	require.True(t, q.Empty())
}

func TestReceivedPacketQueueStorage(t *testing.T) {
	if israce.Enabled {
		t.Skip("the race detector allocates")
	}
	h1 := &pathReceiver{id: 1}
	h2 := &pathReceiver{id: 2}
	for _, h := range []*pathReceiver{h1, h2} { // main and side queue
		var q receivedPacketQueue
		q.Init(h1)
		now := monotime.Now()
		pushAndDrain := func(n int) {
			for range n {
				q.Push(receivedPacket{rcvTime: now}, h)
			}
			for !q.Empty() {
				q.Pop()
			}
		}
		allocs := func(interval time.Duration) float64 {
			return testing.AllocsPerRun(10, func() {
				now = now.Add(interval)
				pushAndDrain(1)
				pushAndDrain(maxIdleQueueCap + 1)
			})
		}
		require.Zero(t, allocs(burstStorageRetention-1))
		require.NotZero(t, allocs(burstStorageRetention))
	}
}
