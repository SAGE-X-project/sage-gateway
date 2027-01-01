// Package header has what both modes ask about HTTP headers.
package header

import (
	"net/http"
	"strings"
)

// Encoded reports whether h says that the body is encoded, in any of its
// Content-Encoding lines.
func Encoded(h http.Header) bool {
	for _, line := range h.Values("Content-Encoding") {
		if line != "" && !strings.EqualFold(line, "identity") {
			return true
		}
	}
	return false
}
