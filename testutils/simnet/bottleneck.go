package simnet

import (
	"sync"
	"time"
)

// bottleneck sends the packets from a CoDel queue at the link's bandwidth.
// The packet due to leave at time t leaves the queue before packets that arrive at t are enqueued,
// no matter which goroutine runs first.
type bottleneck struct {
	bandwidth int
	send      func(Packet)

	mu        sync.Mutex
	queue     *codelQueue
	closed    bool
	newPacket chan struct{}
	// the dequeued packet that Run hasn't picked up yet
	next *Packet
	// when the link finishes sending the last dequeued packet and can send the next one
	freeAt time.Time
}

func newBottleneck(s LinkSettings, send func(Packet)) *bottleneck {
	return &bottleneck{
		bandwidth: s.Bandwidth,
		send:      send,
		queue:     newCodelQueue(s.MTU),
		newPacket: make(chan struct{}, 1),
	}
}

// Enqueue adds p to the queue.
func (b *bottleneck) Enqueue(p Packet) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed {
		return
	}
	now := time.Now()
	b.depart(now)
	b.queue.Enqueue(p, now)

	select {
	case b.newPacket <- struct{}{}:
	default:
	}
}

// Run sends the packets, one at a time, until Close is called.
func (b *bottleneck) Run() {
	for {
		b.mu.Lock()
		if b.closed {
			b.mu.Unlock()
			return
		}
		b.depart(time.Now())
		p := b.next
		b.next = nil
		freeAt := b.freeAt
		b.mu.Unlock()

		if p == nil {
			<-b.newPacket
			continue
		}
		time.Sleep(time.Until(freeAt))
		b.send(*p)
	}
}

// Close stops Run.
func (b *bottleneck) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.closed = true
	close(b.newPacket)
}

// depart dequeues the next packet if the link is free.
func (b *bottleneck) depart(now time.Time) {
	if b.next != nil || now.Before(b.freeAt) {
		return
	}
	b.next = b.queue.Dequeue(now)
	if b.next != nil {
		b.freeAt = now.Add(time.Duration(len(b.next.Data)*8) * time.Second / time.Duration(b.bandwidth))
	}
}
