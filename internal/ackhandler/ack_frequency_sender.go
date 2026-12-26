package ackhandler

import (
	"time"

	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/wire"
)

// The ackFrequencySender requests an Ack-Eliciting Threshold from the peer.
// At most one ACK_FREQUENCY frame is in flight at any time.
type ackFrequencySender struct {
	nextSeq   uint64
	threshold uint64 // the last value sent, or 0 if that frame was lost
	inFlight  bool
}

var _ FrameHandler = &ackFrequencySender{}

func newAckFrequencySender() *ackFrequencySender {
	return &ackFrequencySender{threshold: defaultAckElicitingThreshold}
}

// GetFrame returns an ACK_FREQUENCY frame if the threshold differs from the last value sent.
func (s *ackFrequencySender) GetFrame(threshold uint64, maxAckDelay time.Duration, maxLen protocol.ByteCount, v protocol.Version) (Frame, bool) {
	if s.inFlight || threshold == s.threshold {
		return Frame{}, false
	}
	f := &wire.AckFrequencyFrame{
		SequenceNumber:        s.nextSeq,
		AckElicitingThreshold: threshold,
		RequestedMaxAckDelay:  maxAckDelay,
		ReorderingThreshold:   defaultReorderingThreshold,
	}
	if f.Length(v) > maxLen {
		return Frame{}, false
	}
	s.nextSeq++
	s.threshold = threshold
	s.inFlight = true
	return Frame{Frame: f, Handler: s}, true
}

func (s *ackFrequencySender) OnAcked(wire.Frame) { s.inFlight = false }

func (s *ackFrequencySender) OnLost(wire.Frame) {
	s.inFlight = false
	s.threshold = 0
}
