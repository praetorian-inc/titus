package validator

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDatabaseDialerRejectsNonPublicAddresses(t *testing.T) {
	for _, addr := range []string{"127.0.0.2:80", "0.0.0.0:80", "169.254.169.254:80", "10.0.0.1:80", "172.20.0.1:80", "192.168.1.1:80", "100.100.100.200:80", "[::ffff:127.0.0.1]:80", "[::1]:80", "[fe80::1]:80", "[fd00::1]:80"} {
		require.Error(t, checkDatabaseAddress("tcp6", addr, nil), addr)
	}
	require.Error(t, checkDatabaseAddress("unix", "/tmp/db.sock", nil))
	require.NoError(t, checkDatabaseAddress("tcp4", "1.1.1.1:6379", nil))
	require.NoError(t, checkDatabaseAddress("tcp6", "[2606:4700:4700::1111]:27017", nil))
}
