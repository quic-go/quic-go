package simnet

import (
	"net"
	"sync"
	"time"
)

// packetWithDeliveryTime holds a packet along with its scheduled delivery time
type packetWithDeliveryTime struct {
	Packet
	DeliveryTime time.Time
}

// LinkSettings defines the network characteristics for a simulated link direction
type LinkSettings struct {
	// MTU (Maximum Transmission Unit) specifies the maximum packet size in bytes
	MTU int
	// Bandwidth in bits per second.
	// Packets wait in a CoDel queue (RFC 8289) that marks ECN-capable packets and drops others.
	// Zero means infinite bandwidth and no queuing.
	Bandwidth int
}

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
	// when the link has sent the last dequeued packet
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

// SimulatedLink simulates a bidirectional network link with variable latency and MTU constraints
type SimulatedLink struct {
	// Internal state for lifecycle management
	wg sync.WaitGroup

	// Queues for packet delivery timing
	downstreamQueue *queue
	upstreamQueue   *queue
	// nil if the bandwidth is infinite
	downstreamBottleneck *bottleneck
	upstreamBottleneck   *bottleneck

	// Configuration for link characteristics
	UplinkSettings   LinkSettings
	DownlinkSettings LinkSettings

	// Latency specifies a fixed network delay for downlink packets
	// If both Latency and LatencyFunc are set, LatencyFunc takes precedence
	Latency time.Duration

	// LatencyFunc computes the network delay for each downlink packet
	// This allows variable latency based on packet source/destination
	// If nil, Latency field is used instead
	LatencyFunc func(Packet) time.Duration

	// Packet routing interfaces
	UploadPacket   Router
	downloadPacket PacketReceiver
}

func (l *SimulatedLink) AddNode(addr net.Addr, receiver PacketReceiver) {
	l.downloadPacket = receiver
}

func (l *SimulatedLink) Start() {
	if l.downloadPacket == nil {
		panic("SimulatedLink.Start() called without having added a packet receiver")
	}

	// Sane defaults
	if l.DownlinkSettings.MTU == 0 {
		l.DownlinkSettings.MTU = 1400
	}
	if l.UplinkSettings.MTU == 0 {
		l.UplinkSettings.MTU = 1400
	}

	l.downstreamQueue = newQueue()
	l.upstreamQueue = newQueue()
	if l.DownlinkSettings.Bandwidth > 0 {
		l.downstreamBottleneck = newBottleneck(l.DownlinkSettings, l.enqueueDownstream)
		l.wg.Go(l.downstreamBottleneck.Run)
	}
	if l.UplinkSettings.Bandwidth > 0 {
		l.upstreamBottleneck = newBottleneck(l.UplinkSettings, l.enqueueUpstream)
		l.wg.Go(l.upstreamBottleneck.Run)
	}

	l.wg.Go(func() { l.backgroundDownlink() })
	l.wg.Go(func() { l.backgroundUplink() })
}

func (l *SimulatedLink) Close() error {
	if l.downstreamBottleneck != nil {
		l.downstreamBottleneck.Close()
	}
	if l.upstreamBottleneck != nil {
		l.upstreamBottleneck.Close()
	}
	l.downstreamQueue.Close()
	l.upstreamQueue.Close()
	l.wg.Wait()
	return nil
}

func (l *SimulatedLink) backgroundDownlink() {
	for {
		// Dequeue a packet (this will block until packet is ready for delivery)
		// Dequeue() returns false when the queue is closed
		p, ok := l.downstreamQueue.Dequeue()
		if !ok {
			return
		}

		// Deliver the packet
		l.downloadPacket.RecvPacket(p.Packet)
	}
}

func (l *SimulatedLink) backgroundUplink() {
	for {
		// Dequeue a packet (this will block until packet is ready for delivery)
		// Dequeue() returns false when the queue is closed
		p, ok := l.upstreamQueue.Dequeue()
		if !ok {
			return
		}

		// Deliver the packet
		_ = l.UploadPacket.SendPacket(p.Packet)
	}
}

func (l *SimulatedLink) SendPacket(p Packet) error {
	if len(p.Data) > l.UplinkSettings.MTU {
		// Drop packet if it's too large
		return nil
	}

	if l.upstreamBottleneck != nil {
		l.upstreamBottleneck.Enqueue(p)
		return nil
	}
	l.enqueueUpstream(p)
	return nil
}

func (l *SimulatedLink) enqueueUpstream(p Packet) {
	// Uplink has no latency
	l.upstreamQueue.Enqueue(&packetWithDeliveryTime{
		Packet:       p,
		DeliveryTime: time.Now(),
	})
}

func (l *SimulatedLink) RecvPacket(p Packet) {
	if len(p.Data) > l.DownlinkSettings.MTU {
		// Drop packet if it's too large
		return
	}

	if l.downstreamBottleneck != nil {
		l.downstreamBottleneck.Enqueue(p)
		return
	}
	l.enqueueDownstream(p)
}

func (l *SimulatedLink) enqueueDownstream(p Packet) {
	// Calculate delivery time based on downlink latency
	var latency time.Duration
	if l.LatencyFunc != nil {
		latency = l.LatencyFunc(p)
	} else {
		latency = l.Latency
	}
	l.downstreamQueue.Enqueue(&packetWithDeliveryTime{
		Packet:       p,
		DeliveryTime: time.Now().Add(latency),
	})
}
