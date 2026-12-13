package quic

import (
	"github.com/quic-go/quic-go/internal/ackhandler"

	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/wire"
)

type retransmissionQueue struct {
	initial   []*wire.CryptoFrame
	handshake []*wire.CryptoFrame
	appData   []*wire.CryptoFrame
}

func newRetransmissionQueue() *retransmissionQueue {
	return &retransmissionQueue{}
}

func (q *retransmissionQueue) HasData(encLevel protocol.EncryptionLevel) bool {
	//nolint:exhaustive // 0-RTT packets don't carry CRYPTO frames.
	switch encLevel {
	case protocol.EncryptionInitial:
		return len(q.initial) > 0
	case protocol.EncryptionHandshake:
		return len(q.handshake) > 0
	case protocol.Encryption1RTT:
		return len(q.appData) > 0
	}
	return false
}

func (q *retransmissionQueue) GetFrame(encLevel protocol.EncryptionLevel, maxLen protocol.ByteCount, v protocol.Version) wire.Frame {
	var frames *[]*wire.CryptoFrame
	//nolint:exhaustive // 0-RTT packets don't carry CRYPTO frames.
	switch encLevel {
	case protocol.EncryptionInitial:
		frames = &q.initial
	case protocol.EncryptionHandshake:
		frames = &q.handshake
	case protocol.Encryption1RTT:
		frames = &q.appData
	default:
		return nil
	}
	if len(*frames) == 0 {
		return nil
	}

	f := (*frames)[0]
	newFrame, needsSplit := f.MaybeSplitOffFrame(maxLen, v)
	if newFrame == nil && !needsSplit { // the whole frame fits
		*frames = (*frames)[1:]
		return f
	}
	if newFrame != nil { // frame was split. Leave the original frame in the queue.
		return newFrame
	}
	return nil
}

func (q *retransmissionQueue) AckHandler(encLevel protocol.EncryptionLevel) ackhandler.FrameHandler {
	switch encLevel {
	case protocol.EncryptionInitial:
		return (*retransmissionQueueInitialAckHandler)(q)
	case protocol.EncryptionHandshake:
		return (*retransmissionQueueHandshakeAckHandler)(q)
	case protocol.Encryption0RTT, protocol.Encryption1RTT:
		return (*retransmissionQueueAppDataAckHandler)(q)
	}
	return nil
}

type retransmissionQueueInitialAckHandler retransmissionQueue

func (q *retransmissionQueueInitialAckHandler) OnAcked(wire.Frame) {}
func (q *retransmissionQueueInitialAckHandler) OnLost(f wire.Frame) {
	q.initial = append(q.initial, f.(*wire.CryptoFrame))
}

type retransmissionQueueHandshakeAckHandler retransmissionQueue

func (q *retransmissionQueueHandshakeAckHandler) OnAcked(wire.Frame) {}
func (q *retransmissionQueueHandshakeAckHandler) OnLost(f wire.Frame) {
	q.handshake = append(q.handshake, f.(*wire.CryptoFrame))
}

type retransmissionQueueAppDataAckHandler retransmissionQueue

func (q *retransmissionQueueAppDataAckHandler) OnAcked(wire.Frame) {}
func (q *retransmissionQueueAppDataAckHandler) OnLost(f wire.Frame) {
	q.appData = append(q.appData, f.(*wire.CryptoFrame))
}
