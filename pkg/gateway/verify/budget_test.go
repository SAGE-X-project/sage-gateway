package verify

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"
)

func TestBudget(t *testing.T) {
	b := newBudget(1 << 20)
	if cap(b) != heldBodies {
		t.Fatalf("%d parts", cap(b))
	}
	body := func(ctx context.Context, n int) *heldBody {
		return b.hold(ctx, io.NopCloser(bytes.NewReader(make([]byte, n))))
	}
	read := func(h *heldBody, want int) {
		t.Helper()
		if data, err := io.ReadAll(h); err != nil || len(data) != want {
			t.Errorf("%d bytes, %v", len(data), err)
		}
	}
	ctx := context.Background()
	small := body(ctx, freeBytes-1)
	read(small, freeBytes-1)
	if len(b) != 0 {
		t.Errorf("a small body takes %d parts", len(b))
	}
	large := body(ctx, freeBytes+heldBodies*partBytes-1)
	read(large, freeBytes+heldBodies*partBytes-1)
	if len(b) != heldBodies {
		t.Errorf("a body that fills the budget takes %d parts", len(b))
	}

	full := body(ctx, freeBytes+1)
	if _, err := io.ReadAll(full); !errors.Is(err, errBudget) || !full.full {
		t.Errorf("no room: %v", err)
	}
	gone, cancel := context.WithCancel(ctx)
	cancel()
	left := body(gone, freeBytes+1)
	if _, err := io.ReadAll(left); !errors.Is(err, context.Canceled) || left.full {
		t.Errorf("the peer is gone: %v", err)
	}
	time.AfterFunc(50*time.Millisecond, large.release)
	waited := body(ctx, freeBytes+1)
	read(waited, freeBytes+1)
	waited.release()
	waited.release()
	if len(b) != 0 {
		t.Errorf("%d parts are left", len(b))
	}
}

// HTTP_PROXY does not choose where requests go.
func TestTransport(t *testing.T) {
	if newTransport().Proxy != nil {
		t.Error("the transport uses a proxy")
	}
}
