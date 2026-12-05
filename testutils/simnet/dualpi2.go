package simnet

import (
	"time"

	"github.com/quic-go/quic-go/internal/protocol"
)

// DualPI2 parameters, from RFC 9332, Figure 2
const (
	// DualQ Coupled framework parameters
	dualPI2K = 2 // coupling factor
	// The WRR scheduler gives the Classic queue a weight of 1/16:
	// while both queues have packets, it sends this many L4S packets per Classic packet.
	dualPI2L4SPacketsPerClassic = 15

	// PI2 Classic AQM parameters
	dualPI2Target = 15 * time.Millisecond
	dualPI2RTTMax = 100 * time.Millisecond
	// PI2 constants derived from the PI2 parameters
	dualPI2PCMax   = min(1.0/(dualPI2K*dualPI2K), 1)
	dualPI2Tupdate = min(dualPI2Target, dualPI2RTTMax/3)
	dualPI2Alpha   = 0.1 * float64(dualPI2Tupdate) * float64(time.Second) / (float64(dualPI2RTTMax) * float64(dualPI2RTTMax))
	dualPI2Beta    = 0.3 * float64(time.Second) / float64(dualPI2RTTMax)

	// L4S ramp AQM parameters
	dualPI2MinTh = 800 * time.Microsecond
	dualPI2Range = 400 * time.Microsecond
	dualPI2MaxTh = dualPI2MinTh + dualPI2Range
	dualPI2ThLen = 1 // packets
	// L4S constants
	dualPI2PLMax = 1
)

// dualPI2 is the DualQ Coupled PI2 AQM (RFC 9332, Appendix A).
// ECT(1) and CE packets use the L4S queue, all others the Classic queue.
type dualPI2 struct {
	mtu   int
	limit int // bytes

	lq dualPI2Queue
	cq dualPI2Queue

	// L4S packets the WRR scheduler sends before the next Classic packet
	l4sCredit int

	// PI2 state, named as in RFC 9332
	pPrime float64 // p'
	pCL    float64
	pC     float64
	prevq  time.Duration

	// when the next update is due
	nextUpdate time.Time
}

var _ aqm = &dualPI2{}

func newDualPI2(mtu, bandwidth int, now time.Time) *dualPI2 {
	maxLinkRate := float64(bandwidth / 8) // bytes per second
	return &dualPI2{
		mtu:        mtu,
		limit:      int(maxLinkRate * (250 * time.Millisecond).Seconds()),
		l4sCredit:  dualPI2L4SPacketsPerClassic,
		nextUpdate: now.Add(dualPI2Tupdate),
	}
}

// Enqueue is RFC 9332's dualpi2_enqueue().
func (q *dualPI2) Enqueue(pkt Packet, now time.Time) {
	q.runUpdates(now)

	// drop the packet if the buffer is full
	if q.lq.Bytes()+q.cq.Bytes()+q.mtu > q.limit {
		return
	}
	if pkt.ECN == protocol.ECT1 || pkt.ECN == protocol.ECNCE {
		q.lq.Enqueue(pkt, now)
	} else {
		q.cq.Enqueue(pkt, now)
	}
}

// Dequeue is RFC 9332's dualpi2_dequeue(), including the edge cases (Figure 7).
// It returns nil if both queues are empty.
func (q *dualPI2) Dequeue(now time.Time) *Packet {
	q.runUpdates(now)

	for q.lq.Bytes()+q.cq.Bytes() > 0 {
		// Deviation from the pseudocode: like the Linux implementation (RFC 9332, Appendix A.1),
		// don't apply Classic and coupled marking or dropping if less than 2 MTU are queued.
		pCL := q.pCL
		pC := q.pC
		if q.lq.Bytes()+q.cq.Bytes() < 2*q.mtu {
			pCL = 0
			pC = 0
		}
		if q.scheduler() == &q.lq {
			pkt := q.lq.Dequeue()
			if pCL < dualPI2PLMax {
				var pLPrime float64
				if q.lq.Len() > dualPI2ThLen {
					pLPrime = laqm(q.lq.Time(now))
				}
				pL := max(pLPrime, pCL)
				if q.lq.Recur(pL) {
					pkt.ECN = protocol.ECNCE
				}
			} else {
				// overload saturation: revert to Classic drop
				if q.lq.Recur(pC) {
					continue
				}
				// Deviation from the pseudocode: p_CL >= 1 here, and recur() would carry the excess into the drop above,
				// dropping more than p_C. Clamped, it marks all remaining packets, as RFC 9332, Appendix A.2 describes.
				if q.lq.Recur(min(pCL, 1)) {
					pkt.ECN = protocol.ECNCE
				}
			}
			return &pkt.Packet
		}

		pkt := q.cq.Dequeue()
		if q.cq.Recur(pC) {
			// drop Not-ECT packets, and all packets on overload
			if !isECNCapable(pkt.ECN) || pC >= dualPI2PCMax {
				continue
			}
			pkt.ECN = protocol.ECNCE
		}
		return &pkt.Packet
	}
	return nil
}

// scheduler is a WRR scheduler.
// The credit only changes if both queues have packets.
func (q *dualPI2) scheduler() *dualPI2Queue {
	if q.cq.Len() == 0 {
		return &q.lq
	}
	if q.lq.Len() == 0 {
		return &q.cq
	}
	if q.l4sCredit > 0 {
		q.l4sCredit--
		return &q.lq
	}
	q.l4sCredit = dualPI2L4SPacketsPerClassic
	return &q.cq
}

// runUpdates runs every update due by now at its scheduled time, before packets that arrive or leave then.
// This is equivalent to a timer: only Enqueue and Dequeue change the queues or use p_CL and p_C.
func (q *dualPI2) runUpdates(now time.Time) {
	for !now.Before(q.nextUpdate) {
		q.update(q.nextUpdate)
		q.nextUpdate = q.nextUpdate.Add(dualPI2Tupdate)
	}
}

// update is RFC 9332's dualpi2_update(), including the overload code (Figure 8).
func (q *dualPI2) update(now time.Time) {
	curq := max(q.cq.Time(now), q.lq.Time(now))
	q.pPrime += dualPI2Alpha*(curq-dualPI2Target).Seconds() + dualPI2Beta*(curq-q.prevq).Seconds()
	q.pPrime = min(max(q.pPrime, 0), 1)
	q.pCL = q.pPrime * dualPI2K
	q.pC = q.pPrime * q.pPrime
	q.prevq = curq
}

// laqm is RFC 9332's Native L4S AQM, a ramp from minTh to maxTh.
func laqm(qdelay time.Duration) float64 {
	if qdelay >= dualPI2MaxTh {
		return 1
	}
	if qdelay > dualPI2MinTh {
		return float64(qdelay-dualPI2MinTh) / float64(dualPI2Range)
	}
	return 0
}

type dualPI2Packet struct {
	Packet
	Timestamp time.Time
}

// dualPI2Queue is one of DualPI2's two FIFO queues.
type dualPI2Queue struct {
	packets []dualPI2Packet
	bytes   int
	count   float64 // for Recur
}

func (q *dualPI2Queue) Enqueue(pkt Packet, timestamp time.Time) {
	q.packets = append(q.packets, dualPI2Packet{Packet: pkt, Timestamp: timestamp})
	q.bytes += len(pkt.Data)
}

// Dequeue removes the head packet. The queue must not be empty.
func (q *dualPI2Queue) Dequeue() dualPI2Packet {
	pkt := q.packets[0]
	q.packets = q.packets[1:]
	q.bytes -= len(pkt.Data)
	return pkt
}

// Bytes returns the queue length in bytes.
func (q *dualPI2Queue) Bytes() int { return q.bytes }

// Len returns the queue length in packets.
func (q *dualPI2Queue) Len() int { return len(q.packets) }

// Time returns how long the head packet has been queued, or 0 if the queue is empty.
func (q *dualPI2Queue) Time(now time.Time) time.Duration {
	if len(q.packets) == 0 {
		return 0
	}
	return now.Sub(q.packets[0].Timestamp)
}

// Recur is RFC 9332's recur(). It returns true with the given likelihood, without randomness.
func (q *dualPI2Queue) Recur(likelihood float64) bool {
	q.count += likelihood
	if q.count > 1 {
		q.count--
		return true
	}
	return false
}
