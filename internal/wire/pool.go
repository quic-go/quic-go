package wire

import (
	"sync"

	"github.com/quic-go/quic-go/internal/protocol"
)

// MinStreamFrameBufferSize is the minimum data length for keeping a pooled buffer
// when receiving a STREAM frame, sending it for the first time, or queuing the
// remainder of a frame split for retransmission.
// This protects against a DoS where an attacker would make us hold many very small
// STREAM frames to consume a lot of memory.
const MinStreamFrameBufferSize = 128

var pool sync.Pool

func init() {
	pool.New = func() any {
		return &StreamFrame{
			Data:     make([]byte, 0, protocol.MaxPacketBufferSize),
			fromPool: true,
		}
	}
}

func GetStreamFrame() *StreamFrame {
	f := pool.Get().(*StreamFrame)
	return f
}

func putStreamFrame(f *StreamFrame) {
	if !f.fromPool {
		return
	}
	if protocol.ByteCount(cap(f.Data)) != protocol.MaxPacketBufferSize {
		panic("wire.PutStreamFrame called with packet of wrong size!")
	}
	pool.Put(f)
}
