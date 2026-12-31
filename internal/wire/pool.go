package wire

import (
	"sync"

	"github.com/quic-go/quic-go/internal/protocol"
)

// MinStreamFrameBufferSize is the minimum size for which GetStreamFrame uses a pooled buffer.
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

func usePool(size protocol.ByteCount) bool {
	return size >= MinStreamFrameBufferSize && size <= protocol.MaxPacketBufferSize
}

// GetStreamFrame returns a STREAM frame with a buffer for size bytes of data
func GetStreamFrame(size protocol.ByteCount) *StreamFrame {
	if usePool(size) {
		return pool.Get().(*StreamFrame)
	}
	return &StreamFrame{Data: make([]byte, 0, size)}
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
