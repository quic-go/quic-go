package ackhandler

import (
	"fmt"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/qerr"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
)

// By default, an ACK is sent immediately for every out-of-order packet.
const defaultReorderingThreshold = 1

// The receivedPacketTracker tracks packets for the Initial and Handshake packet number space.
// Every received packet is acknowledged immediately.
type receivedPacketTracker struct {
	ect0, ect1, ecnce uint64

	packetHistory receivedPacketHistory

	lastAck   *wire.AckFrame
	hasNewAck bool // true as soon as we received an ack-eliciting new packet
}

func newReceivedPacketTracker() *receivedPacketTracker {
	return &receivedPacketTracker{packetHistory: *newReceivedPacketHistory()}
}

func (h *receivedPacketTracker) ReceivedPacket(pn protocol.PacketNumber, ecn protocol.ECN, ackEliciting bool) error {
	if isNew := h.packetHistory.ReceivedPacket(pn); !isNew {
		return fmt.Errorf("receivedPacketTracker BUG: ReceivedPacket called for old / duplicate packet %d", pn)
	}

	//nolint:exhaustive // Only need to count ECT(0), ECT(1) and ECN-CE.
	switch ecn {
	case protocol.ECT0:
		h.ect0++
	case protocol.ECT1:
		h.ect1++
	case protocol.ECNCE:
		h.ecnce++
	}
	if !ackEliciting {
		return nil
	}
	h.hasNewAck = true
	return nil
}

func (h *receivedPacketTracker) GetAckFrame() *wire.AckFrame {
	if !h.hasNewAck {
		return nil
	}

	// This function always returns the same ACK frame struct, filled with the most recent values.
	ack := h.lastAck
	if ack == nil {
		ack = &wire.AckFrame{}
	}
	ack.Reset()
	ack.ECT0 = h.ect0
	ack.ECT1 = h.ect1
	ack.ECNCE = h.ecnce
	for r := range h.packetHistory.Backward() {
		ack.AckRanges = append(ack.AckRanges, wire.AckRange{Smallest: r.Start, Largest: r.End})
	}

	h.lastAck = ack
	h.hasNewAck = false
	return ack
}

func (h *receivedPacketTracker) IsPotentiallyDuplicate(pn protocol.PacketNumber) bool {
	return h.packetHistory.IsPotentiallyDuplicate(pn)
}

// MaxAckDelay is the maximum time by which we delay sending ACKs, unless the peer requests a different value.
const MaxAckDelay = 25 * time.Millisecond

// MinAckDelay is the value for our min_ack_delay transport parameter.
// The peer must not request a smaller max_ack_delay.
// It is larger than TimerGranularity, since the ACK alarm is set to fire early by that amount.
const MinAckDelay = 2 * protocol.TimerGranularity

// By default, an ACK is sent for every second ack-eliciting packet.
const defaultAckElicitingThreshold = 1

// The appDataReceivedPacketTracker tracks packets received in the Application Data packet number space.
// It waits until more than ackElicitingThreshold packets were received before queueing an ACK, or until the max_ack_delay was reached.
type appDataReceivedPacketTracker struct {
	receivedPacketTracker

	largestObservedRcvdTime monotime.Time

	smallestObserved protocol.PacketNumber
	largestObserved  protocol.PacketNumber
	ignoreBelow      protocol.PacketNumber

	lastPacketECNCE bool // the most recently received packet was ECN-CE marked
	pendingECNCEAck bool // the next ack-eliciting packet triggers an ACK, since an ECN-CE marked packet was received

	ackQueued bool // true if we need send a new ACK

	nextAckFrequencySeq   uint64 // ACK_FREQUENCY frames with a smaller sequence number are obsolete
	ackElicitingThreshold int    // number of ack-eliciting packets that can be received without sending an ACK
	maxAckDelay           time.Duration
	reorderingThreshold   protocol.PacketNumber // if 0, out-of-order packets don't trigger an immediate ACK

	ackElicitingPacketsReceivedSinceLastAck int
	ackAlarm                                monotime.Time

	logger utils.Logger
}

func newAppDataReceivedPacketTracker(logger utils.Logger) *appDataReceivedPacketTracker {
	h := &appDataReceivedPacketTracker{
		receivedPacketTracker: *newReceivedPacketTracker(),
		smallestObserved:      protocol.InvalidPacketNumber,
		ackElicitingThreshold: defaultAckElicitingThreshold,
		maxAckDelay:           MaxAckDelay,
		reorderingThreshold:   defaultReorderingThreshold,
		logger:                logger,
	}
	return h
}

func (h *appDataReceivedPacketTracker) ReceivedPacket(pn protocol.PacketNumber, ecn protocol.ECN, rcvTime monotime.Time, ackEliciting bool) error {
	if err := h.receivedPacketTracker.ReceivedPacket(pn, ecn, ackEliciting); err != nil {
		return err
	}
	if h.smallestObserved == protocol.InvalidPacketNumber || pn < h.smallestObserved {
		h.smallestObserved = pn
	}
	if pn >= h.largestObserved {
		h.largestObserved = pn
		h.largestObservedRcvdTime = rcvTime
	}
	// If the threshold is larger than 1, only the first of multiple consecutive ECN-CE marked packets triggers an ACK.
	// If that packet is not ack-eliciting, the next ack-eliciting packet triggers the ACK
	// (Section 6.3 of draft-ietf-quic-ack-frequency).
	if h.ackElicitingThreshold > 1 && ecn == protocol.ECNCE && !h.lastPacketECNCE {
		h.pendingECNCEAck = true
	}
	h.lastPacketECNCE = ecn == protocol.ECNCE
	if !ackEliciting {
		return nil
	}
	h.ackElicitingPacketsReceivedSinceLastAck++
	isMissing := h.isMissing(pn)
	if !h.ackQueued && h.shouldQueueACK(pn, ecn, isMissing) {
		h.QueueACK()
	}
	if !h.ackQueued {
		// No ACK queued, but we'll need to acknowledge the packet after max_ack_delay.
		// An alarm set for a previous packet expires earlier, unless the max_ack_delay was reduced since.
		alarm := rcvTime.Add(h.maxAckDelay)
		if h.ackAlarm.IsZero() || alarm.Before(h.ackAlarm) {
			h.ackAlarm = alarm
			if h.logger.Debug() {
				h.logger.Debugf("\tSetting ACK timer to max ack delay: %s", h.maxAckDelay)
			}
		}
	}
	return nil
}

// HandleAckFrequencyFrame applies the values requested by the peer, unless the frame is obsolete.
func (h *appDataReceivedPacketTracker) HandleAckFrequencyFrame(f *wire.AckFrequencyFrame) error {
	// Section 4 of draft-ietf-quic-ack-frequency requires closing the connection
	// if the requested value is smaller than the min_ack_delay that we advertised.
	if f.RequestedMaxAckDelay < MinAckDelay {
		return &qerr.TransportError{
			ErrorCode:    qerr.ProtocolViolation,
			FrameType:    uint64(wire.FrameTypeAckFrequency),
			ErrorMessage: fmt.Sprintf("invalid Requested Max Ack Delay: %s (min_ack_delay: %s)", f.RequestedMaxAckDelay, MinAckDelay),
		}
	}
	if f.SequenceNumber < h.nextAckFrequencySeq {
		return nil
	}
	h.nextAckFrequencySeq = f.SequenceNumber + 1
	// The packet history holds at most MaxNumAckRanges ranges, and drops the oldest one if there are more.
	// For example, if every other packet is lost, every packet we receive starts a new range.
	// If the threshold was larger than that, we'd drop ranges before sending an ACK for them.
	h.ackElicitingThreshold = int(min(f.AckElicitingThreshold, protocol.MaxNumAckRanges-1))
	h.maxAckDelay = f.RequestedMaxAckDelay - protocol.TimerGranularity
	h.reorderingThreshold = f.ReorderingThreshold
	return nil
}

// IgnoreBelow sets a lower limit for acknowledging packets.
// Packets with packet numbers smaller than p will not be acked.
func (h *appDataReceivedPacketTracker) IgnoreBelow(pn protocol.PacketNumber) {
	if pn <= h.ignoreBelow {
		return
	}
	h.ignoreBelow = pn
	h.packetHistory.DeleteBelow(pn)
	if h.logger.Debug() {
		h.logger.Debugf("\tIgnoring all packets below %d.", pn)
	}
}

// isMissing says if the last ACK allowed the peer to declare this packet lost.
func (h *appDataReceivedPacketTracker) isMissing(p protocol.PacketNumber) bool {
	if h.lastAck == nil || h.reorderingThreshold == 0 {
		return false
	}
	return p <= h.lastAck.LargestAcked()-h.reorderingThreshold
}

// hasNewMissingPackets says if sending an ACK now would allow the peer to declare more packets lost
// (Section 6.2 of draft-ietf-quic-ack-frequency).
func (h *appDataReceivedPacketTracker) hasNewMissingPackets() bool {
	if h.reorderingThreshold == 0 {
		return false
	}
	// packets below the smallest received packet are not considered missing
	largestReportedMissing := h.smallestObserved
	if h.lastAck != nil {
		largestReportedMissing = max(largestReportedMissing, h.lastAck.LargestAcked()-h.reorderingThreshold)
	}
	return h.packetHistory.HighestMissingUpTo(h.largestObserved-h.reorderingThreshold) > largestReportedMissing
}

func (h *appDataReceivedPacketTracker) shouldQueueACK(pn protocol.PacketNumber, ecn protocol.ECN, wasMissing bool) bool {
	// Send an ACK if this packet was reported missing in an ACK sent before.
	// Ack decimation with reordering relies on the timer to send an ACK, but if
	// missing packets we reported in the previous ACK, send an ACK immediately.
	if wasMissing {
		if h.logger.Debug() {
			h.logger.Debugf("\tQueueing ACK because packet %d was missing before.", pn)
		}
		return true
	}

	if h.ackElicitingPacketsReceivedSinceLastAck > h.ackElicitingThreshold {
		if h.logger.Debug() {
			h.logger.Debugf("\tQueueing ACK because %d packets were received after the last ACK (using threshold: %d).", h.ackElicitingPacketsReceivedSinceLastAck, h.ackElicitingThreshold)
		}
		return true
	}

	// queue an ACK if there are new missing packets to report
	if h.hasNewMissingPackets() {
		h.logger.Debugf("\tQueuing ACK because there's a new missing packet to report.")
		return true
	}

	// If the threshold is 0 or 1, every ECN-CE marked packet triggers an ACK.
	if h.pendingECNCEAck || (h.ackElicitingThreshold <= 1 && ecn == protocol.ECNCE) {
		h.logger.Debugf("\tQueuing ACK because a packet was ECN-CE marked.")
		return true
	}
	return false
}

// QueueACK queues an ACK, which is sent as soon as an ack-eliciting packet was received.
func (h *appDataReceivedPacketTracker) QueueACK() {
	h.ackQueued = true
	h.ackAlarm = 0 // cancel the ack alarm
}

func (h *appDataReceivedPacketTracker) GetAckFrame(now monotime.Time, onlyIfQueued bool) *wire.AckFrame {
	if onlyIfQueued && !h.ackQueued {
		if h.ackAlarm.IsZero() || h.ackAlarm.After(now) {
			return nil
		}
		if h.logger.Debug() && !h.ackAlarm.IsZero() {
			h.logger.Debugf("Sending ACK because the ACK timer expired.")
		}
	}
	ack := h.receivedPacketTracker.GetAckFrame()
	if ack == nil {
		return nil
	}
	ack.DelayTime = max(0, now.Sub(h.largestObservedRcvdTime))
	h.ackQueued = false
	h.pendingECNCEAck = false
	h.ackAlarm = 0
	h.ackElicitingPacketsReceivedSinceLastAck = 0
	return ack
}

func (h *appDataReceivedPacketTracker) GetAlarmTimeout() monotime.Time { return h.ackAlarm }
