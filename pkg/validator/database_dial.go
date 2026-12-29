package validator

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// Database targets come from scanned text. Check the resolved address at
// connect time, including every replica discovered by a database driver.
func databaseDialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout, Control: checkDatabaseAddress}
}

var sharedAddressSpace = netip.MustParsePrefix("100.64.0.0/10")

func checkDatabaseAddress(network, address string, _ syscall.RawConn) error {
	addr, err := netip.ParseAddrPort(address)
	ip := addr.Addr().Unmap()
	if err != nil || (network != "tcp4" && network != "tcp6") ||
		!ip.IsGlobalUnicast() || ip.IsPrivate() || sharedAddressSpace.Contains(ip) {
		return errors.New("database validation requires a public TCP address")
	}
	return nil
}
