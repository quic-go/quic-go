package wire

import (
	"sync"

	"github.com/quic-go/quic-go/internal/protocol"
)

// MinStreamFrameBufferSize is the minimum data length of a received STREAM or CRYPTO frame, or
// of the remainder of a STREAM frame split for retransmission, that we use a pooled buffer for.
// This protects against a DoS where an attacker would make us hold many very small frames
// to consume a lot of memory.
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

var cryptoFramePool = sync.Pool{
	New: func() any {
		return &CryptoFrame{
			Data:     make([]byte, 0, protocol.MaxPacketBufferSize),
			fromPool: true,
		}
	},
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
