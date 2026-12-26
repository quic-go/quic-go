package ackhandler

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/qerr"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

func TestReceivedPacketTrackerGenerateACKs(t *testing.T) {
	tracker := newReceivedPacketTracker()

	require.NoError(t, tracker.ReceivedPacket(protocol.PacketNumber(3), protocol.ECNNon, true))
	ack := tracker.GetAckFrame()
	require.NotNil(t, ack)
	require.Equal(t, []wire.AckRange{{Smallest: 3, Largest: 3}}, ack.AckRanges)
	require.Zero(t, ack.DelayTime)

	require.NoError(t, tracker.ReceivedPacket(protocol.PacketNumber(4), protocol.ECNNon, true))
	ack = tracker.GetAckFrame()
	require.NotNil(t, ack)
	require.Equal(t, []wire.AckRange{{Smallest: 3, Largest: 4}}, ack.AckRanges)
	require.Zero(t, ack.DelayTime)

	require.NoError(t, tracker.ReceivedPacket(protocol.PacketNumber(1), protocol.ECNNon, true))
	ack = tracker.GetAckFrame()
	require.NotNil(t, ack)
	require.Equal(t, []wire.AckRange{
		{Smallest: 3, Largest: 4},
		{Smallest: 1, Largest: 1},
	}, ack.AckRanges)
	require.Zero(t, ack.DelayTime)

	// non-ack-eliciting packets don't trigger ACKs
	require.NoError(t, tracker.ReceivedPacket(protocol.PacketNumber(10), protocol.ECNNon, false))
	require.Nil(t, tracker.GetAckFrame())

	require.NoError(t, tracker.ReceivedPacket(protocol.PacketNumber(11), protocol.ECNNon, true))
	ack = tracker.GetAckFrame()
	require.NotNil(t, ack)
	require.Equal(t, []wire.AckRange{
		{Smallest: 10, Largest: 11},
		{Smallest: 3, Largest: 4},
		{Smallest: 1, Largest: 1},
	}, ack.AckRanges)
}

func TestAppDataReceivedPacketTrackerECN(t *testing.T) {
	tr := newAppDataReceivedPacketTracker(utils.DefaultLogger)

	require.NoError(t, tr.ReceivedPacket(0, protocol.ECT0, monotime.Now(), true))
	pn := protocol.PacketNumber(1)
	for range 2 {
		require.NoError(t, tr.ReceivedPacket(pn, protocol.ECT1, monotime.Now(), true))
		pn++
	}
	for range 3 {
		require.NoError(t, tr.ReceivedPacket(pn, protocol.ECNCE, monotime.Now(), true))
		pn++
	}
	ack := tr.GetAckFrame(monotime.Now(), false)
	require.Equal(t, uint64(1), ack.ECT0)
	require.Equal(t, uint64(2), ack.ECT1)
	require.Equal(t, uint64(3), ack.ECNCE)
}

func TestAppDataReceivedPacketTrackerAckEverySecondPacket(t *testing.T) {
	tr := newAppDataReceivedPacketTracker(utils.DefaultLogger)
	require.Nil(t, tr.GetAckFrame(monotime.Now(), true))

	for p := protocol.PacketNumber(1); p <= 20; p++ {
		require.NoError(t, tr.ReceivedPacket(p, protocol.ECNNon, monotime.Now(), true))
		switch p % 2 {
		case 0:
			require.NotNil(t, tr.GetAckFrame(monotime.Now(), true))
		case 1:
			require.Nil(t, tr.GetAckFrame(monotime.Now(), true))
		}
	}
}

func TestAppDataReceivedPacketTrackerAckElicitingThreshold(t *testing.T) {
	tr := newAppDataReceivedPacketTracker(utils.DefaultLogger)
	f := &wire.AckFrequencyFrame{SequenceNumber: 0, AckElicitingThreshold: 4, RequestedMaxAckDelay: 21 * time.Millisecond}
	require.NoError(t, tr.HandleAckFrequencyFrame(f))

	now := monotime.Now()
	for p := range protocol.PacketNumber(3) {
		require.NoError(t, tr.ReceivedPacket(p, protocol.ECNNon, now.Add(time.Duration(p)*time.Millisecond), true))
		// the alarm is set for the first packet
		require.Equal(t, now.Add(20*time.Millisecond), tr.GetAlarmTimeout())
	}
	// a reduced max_ack_delay applies to the next packet
	f = &wire.AckFrequencyFrame{SequenceNumber: 1, AckElicitingThreshold: 4, RequestedMaxAckDelay: 11 * time.Millisecond}
	require.NoError(t, tr.HandleAckFrequencyFrame(f))
	require.NoError(t, tr.ReceivedPacket(3, protocol.ECNNon, now.Add(3*time.Millisecond), true))
	require.Equal(t, now.Add(13*time.Millisecond), tr.GetAlarmTimeout())
	require.Nil(t, tr.GetAckFrame(now, true))

	require.NoError(t, tr.ReceivedPacket(4, protocol.ECNNon, now.Add(4*time.Millisecond), true))
	require.NotNil(t, tr.GetAckFrame(now, true))
}

func TestAppDataReceivedPacketTrackerAlarmTimeout(t *testing.T) {
	tr := newAppDataReceivedPacketTracker(utils.DefaultLogger)

	now := monotime.Now()
	require.NoError(t, tr.ReceivedPacket(1, protocol.ECNNon, now, false))
	require.Nil(t, tr.GetAckFrame(monotime.Now(), true))
	require.Zero(t, tr.GetAlarmTimeout())

	rcvTime := now.Add(10 * time.Millisecond)
	require.NoError(t, tr.ReceivedPacket(2, protocol.ECNNon, rcvTime, true))
	require.Equal(t, rcvTime.Add(MaxAckDelay), tr.GetAlarmTimeout())
	require.Nil(t, tr.GetAckFrame(monotime.Now(), true))

	// no timeout after the ACK has been dequeued
	require.NotNil(t, tr.GetAckFrame(monotime.Now(), false))
	require.Zero(t, tr.GetAlarmTimeout())
}

func TestAppDataReceivedPacketTrackerRequestedMaxAckDelay(t *testing.T) {
	tr := newAppDataReceivedPacketTracker(utils.DefaultLogger)

	f := &wire.AckFrequencyFrame{SequenceNumber: 0, AckElicitingThreshold: 1, RequestedMaxAckDelay: 10 * time.Millisecond}
	require.NoError(t, tr.HandleAckFrequencyFrame(f))
	// a frame with the same sequence number is ignored
	f = &wire.AckFrequencyFrame{SequenceNumber: 0, AckElicitingThreshold: 1, RequestedMaxAckDelay: MinAckDelay}
	require.NoError(t, tr.HandleAckFrequencyFrame(f))

	now := monotime.Now()
	require.NoError(t, tr.ReceivedPacket(1, protocol.ECNNon, now, true))
	require.Equal(t, now.Add(10*time.Millisecond-protocol.TimerGranularity), tr.GetAlarmTimeout())

	f = &wire.AckFrequencyFrame{SequenceNumber: 1, RequestedMaxAckDelay: MinAckDelay - time.Microsecond}
	require.ErrorIs(t,
		tr.HandleAckFrequencyFrame(f),
		&qerr.TransportError{ErrorCode: qerr.ProtocolViolation, FrameType: uint64(wire.FrameTypeAckFrequency)},
	)
}

func TestAppDataReceivedPacketTrackerQueuesECNCE(t *testing.T) {
	tr := newAppDataReceivedPacketTracker(utils.DefaultLogger)

	require.NoError(t, tr.ReceivedPacket(1, protocol.ECNCE, monotime.Now(), true))
	ack := tr.GetAckFrame(monotime.Now(), true)
	require.NotNil(t, ack)
	require.Equal(t, protocol.PacketNumber(1), ack.LargestAcked())
	require.EqualValues(t, 1, ack.ECNCE)

	// by default, every ECN-CE marked packet is acknowledged immediately
	require.NoError(t, tr.ReceivedPacket(2, protocol.ECNCE, monotime.Now(), true))
	require.NotNil(t, tr.GetAckFrame(monotime.Now(), true))

	// with a threshold larger than 1, only the first one is
	f := &wire.AckFrequencyFrame{AckElicitingThreshold: 10, RequestedMaxAckDelay: MaxAckDelay}
	require.NoError(t, tr.HandleAckFrequencyFrame(f))
	now := monotime.Now()
	require.NoError(t, tr.ReceivedPacket(3, protocol.ECNCE, now, true))
	require.Nil(t, tr.GetAckFrame(now, true))
	require.NoError(t, tr.ReceivedPacket(4, protocol.ECT0, now, true))
	require.Nil(t, tr.GetAckFrame(now, true))
	require.NoError(t, tr.ReceivedPacket(5, protocol.ECNCE, now, true))
	require.NotNil(t, tr.GetAckFrame(now, true))

	// if that packet is not ack-eliciting, the next ack-eliciting packet triggers the ACK
	require.NoError(t, tr.ReceivedPacket(6, protocol.ECT0, now, true))
	require.NoError(t, tr.ReceivedPacket(7, protocol.ECNCE, now, false))
	require.Nil(t, tr.GetAckFrame(now, true))
	require.NoError(t, tr.ReceivedPacket(8, protocol.ECT0, now, true))
	require.NotNil(t, tr.GetAckFrame(now, true))

	// ... unless the ECN-CE mark was already reported
	require.NoError(t, tr.ReceivedPacket(9, protocol.ECT0, now, true))
	require.NoError(t, tr.ReceivedPacket(10, protocol.ECNCE, now, false))
	require.NotNil(t, tr.GetAckFrame(now, false))
	require.NoError(t, tr.ReceivedPacket(11, protocol.ECT0, now, true))
	require.Nil(t, tr.GetAckFrame(now, true))
	require.NotNil(t, tr.GetAckFrame(now, false))

	// ... or the threshold is 1
	f = &wire.AckFrequencyFrame{SequenceNumber: 1, AckElicitingThreshold: 1, RequestedMaxAckDelay: MaxAckDelay}
	require.NoError(t, tr.HandleAckFrequencyFrame(f))
	require.NoError(t, tr.ReceivedPacket(12, protocol.ECNCE, now, false))
	require.NoError(t, tr.ReceivedPacket(13, protocol.ECT0, now, true))
	require.Nil(t, tr.GetAckFrame(now, true))
}

func TestAppDataReceivedPacketTrackerMissingPackets(t *testing.T) {
	tr := newAppDataReceivedPacketTracker(utils.DefaultLogger)

	now := monotime.Now()
	require.NoError(t, tr.ReceivedPacket(0, protocol.ECNNon, now, true))
	require.Nil(t, tr.GetAckFrame(now, true))

	require.NoError(t, tr.ReceivedPacket(5, protocol.ECNNon, now, true))
	ack := tr.GetAckFrame(now, true) // ACK: 0 and 5, missing: 1, 2, 3, 4
	require.NotNil(t, ack)
	require.Equal(t, []wire.AckRange{{Smallest: 5, Largest: 5}, {Smallest: 0, Largest: 0}}, ack.AckRanges)

	// now receive one of the missing packets
	require.NoError(t, tr.ReceivedPacket(3, protocol.ECNNon, now, true))
	ack = tr.GetAckFrame(now, true)
	require.NotNil(t, ack)
	require.Equal(t, []wire.AckRange{
		{Smallest: 5, Largest: 5},
		{Smallest: 3, Largest: 3},
		{Smallest: 0, Largest: 0},
	}, ack.AckRanges)

	require.NoError(t, tr.ReceivedPacket(6, protocol.ECNNon, now, true))
	require.Nil(t, tr.GetAckFrame(now, true))
	require.NoError(t, tr.ReceivedPacket(8, protocol.ECNNon, now, true))
	require.NotNil(t, tr.GetAckFrame(now, true))
}

func TestAppDataReceivedPacketTrackerReorderingThreshold(t *testing.T) {
	for _, tc := range []struct {
		name      string
		threshold protocol.PacketNumber
		received  []protocol.PacketNumber
		acks      []protocol.PacketNumber // the packets that trigger an immediate ACK
	}{
		{name: "disabled", threshold: 0, received: []protocol.PacketNumber{0, 1, 3, 7, 2}},
		// Tables 1 and 2 in Section 6.2.1 of draft-ietf-quic-ack-frequency
		{name: "draft, threshold 3", threshold: 3, received: []protocol.PacketNumber{0, 1, 3, 4, 5, 8, 9, 10}, acks: []protocol.PacketNumber{5, 9, 10}},
		{name: "draft, threshold 5", threshold: 5, received: []protocol.PacketNumber{0, 1, 3, 5, 6, 7, 8, 9}, acks: []protocol.PacketNumber{7, 9}},
		// the ACK for packet 5 allows the peer to declare 2 lost, but not 4
		{name: "late packets", threshold: 3, received: []protocol.PacketNumber{0, 1, 3, 5, 6, 4, 2}, acks: []protocol.PacketNumber{5, 2}},
		{name: "first packets not received", threshold: 3, received: []protocol.PacketNumber{4, 5, 6, 7, 8}},
		{name: "first packets reordered", threshold: 3, received: []protocol.PacketNumber{2, 0, 3, 4}, acks: []protocol.PacketNumber{4}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := newAppDataReceivedPacketTracker(utils.DefaultLogger)
			f := &wire.AckFrequencyFrame{AckElicitingThreshold: 100, RequestedMaxAckDelay: MaxAckDelay, ReorderingThreshold: tc.threshold}
			require.NoError(t, tr.HandleAckFrequencyFrame(f))

			var acks []protocol.PacketNumber
			now := monotime.Now()
			for _, pn := range tc.received {
				require.NoError(t, tr.ReceivedPacket(pn, protocol.ECNNon, now, true))
				if tr.GetAckFrame(now, true) != nil {
					acks = append(acks, pn)
				}
			}
			require.Equal(t, tc.acks, acks)
		})
	}
}

func TestAppDataReceivedPacketTrackerDelayTime(t *testing.T) {
	tr := newAppDataReceivedPacketTracker(utils.DefaultLogger)

	now := monotime.Now()
	require.NoError(t, tr.ReceivedPacket(1, protocol.ECNNon, now, true))
	require.NoError(t, tr.ReceivedPacket(2, protocol.ECNNon, now.Add(-1337*time.Millisecond), true))
	ack := tr.GetAckFrame(now, true)
	require.NotNil(t, ack)
	require.Equal(t, 1337*time.Millisecond, ack.DelayTime)

	// don't use a negative delay time
	require.NoError(t, tr.ReceivedPacket(3, protocol.ECNNon, now.Add(time.Hour), true))
	ack = tr.GetAckFrame(now, false)
	require.NotNil(t, ack)
	require.Zero(t, ack.DelayTime)
}

func TestAppDataReceivedPacketTrackerIgnoreBelow(t *testing.T) {
	tr := newAppDataReceivedPacketTracker(utils.DefaultLogger)

	tr.IgnoreBelow(4)
	// check that packets below 7 are considered duplicates
	require.True(t, tr.IsPotentiallyDuplicate(3))
	require.False(t, tr.IsPotentiallyDuplicate(4))

	for i := 5; i <= 10; i++ {
		require.NoError(t, tr.ReceivedPacket(protocol.PacketNumber(i), protocol.ECNNon, monotime.Now(), true))
	}
	ack := tr.GetAckFrame(monotime.Now(), true)
	require.NotNil(t, ack)
	require.Equal(t, []wire.AckRange{{Smallest: 5, Largest: 10}}, ack.AckRanges)

	tr.IgnoreBelow(7)

	require.NoError(t, tr.ReceivedPacket(11, protocol.ECNNon, monotime.Now(), true))
	require.NoError(t, tr.ReceivedPacket(12, protocol.ECNNon, monotime.Now(), true))
	ack = tr.GetAckFrame(monotime.Now(), true)
	require.NotNil(t, ack)
	require.Equal(t, []wire.AckRange{{Smallest: 7, Largest: 12}}, ack.AckRanges)

	// make sure that old packets are not accepted
	require.ErrorContains(t,
		tr.ReceivedPacket(4, protocol.ECNNon, monotime.Now(), true),
		"receivedPacketTracker BUG: ReceivedPacket called for old / duplicate packet 4",
	)
}
