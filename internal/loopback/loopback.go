// Package loopback tells the names and addresses of this computer that no other
// one reaches.
package loopback

import (
	"net/netip"
	"strings"
)

// Host reports whether host, without a port, is localhost or a loopback address.
func Host(host string) bool {
	ip, err := netip.ParseAddr(host)
	return strings.EqualFold(host, "localhost") || err == nil && ip.Unmap().IsLoopback()
}
