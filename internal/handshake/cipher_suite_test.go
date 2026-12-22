package handshake

import (
	"crypto/fips140"
	"crypto/tls"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGetCipherSuiteChaChaFIPS140(t *testing.T) {
	if fips140.Enforced() {
		require.Panics(t, func() {
			getCipherSuite(tls.TLS_CHACHA20_POLY1305_SHA256)
		})
		fips140.WithoutEnforcement(func() {
			cs := getCipherSuite(tls.TLS_CHACHA20_POLY1305_SHA256)
			require.Equal(t, tls.TLS_CHACHA20_POLY1305_SHA256, cs.ID)
			require.NotNil(t, cs.AEAD(make([]byte, cs.KeyLen), make([]byte, cs.IVLen())))
		})
		return
	}

	cs := getCipherSuite(tls.TLS_CHACHA20_POLY1305_SHA256)
	require.Equal(t, tls.TLS_CHACHA20_POLY1305_SHA256, cs.ID)
	require.NotNil(t, cs.AEAD(make([]byte, cs.KeyLen), make([]byte, cs.IVLen())))
}
