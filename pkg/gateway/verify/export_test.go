package verify

import "net/http"

// RoomTaken returns how many bytes of request bodies h counts at the moment.
func RoomTaken(h http.Handler) int { return len(h.(*gate).requests.parts) * partBytes }

// RoomOf returns how many bytes h counts for a request body of n bytes.
func RoomOf(n int) int { return (max(0, n-freeBytes) + partBytes - 1) / partBytes * partBytes }
