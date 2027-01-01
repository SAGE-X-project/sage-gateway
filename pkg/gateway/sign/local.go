package sign

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/sage-x-project/sage-gateway/internal/loopback"
)

// checkLocal returns an error for a request that a web page can have made. A
// browser on this computer sends such requests here too: to a loopback address,
// or to a name that the page's owner lets lead here, which then also gives the
// page the answers. The Host, the Origin and Sec-Fetch-Site show that, and no
// page can set them.
func checkLocal(r *http.Request) error {
	local, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok {
		return errors.New("the address of the connection is not known")
	}
	_, port, err := net.SplitHostPort(local.String())
	if err != nil {
		return errors.New("the connection has no port")
	}
	if !own(r.Host, port) {
		return fmt.Errorf("the Host %q is not this computer with port %s", r.Host, port)
	}
	for _, origin := range r.Header.Values("Origin") {
		u, err := url.Parse(origin)
		if err != nil || u.Scheme != "http" || !own(u.Host, port) {
			return fmt.Errorf("the Origin %q is not this address", origin)
		}
	}
	for _, site := range r.Header.Values("Sec-Fetch-Site") {
		if !strings.EqualFold(site, "same-origin") && !strings.EqualFold(site, "none") {
			return fmt.Errorf("the request comes from another site, Sec-Fetch-Site: %q", site)
		}
	}
	return nil
}

// own reports whether authority is this computer, as no other one is called,
// with the port.
func own(authority, port string) bool {
	host, p, err := net.SplitHostPort(authority)
	if err != nil { // without a port
		host, p = strings.Trim(authority, "[]"), "80"
	}
	return p == port && loopback.Host(host)
}
