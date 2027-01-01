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
	const parts = heldBodies << 20 / partBytes
	b := newBudget(1 << 20)
	if cap(b.parts) != parts {
		t.Fatalf("%d parts", cap(b.parts))
	}
	body := func(ctx context.Context, n int) *heldBody {
		return b.hold(ctx, io.NopCloser(bytes.NewReader(make([]byte, n))), errNoRoom)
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
	if len(b.parts) != 0 {
		t.Errorf("a small body takes %d parts", len(b.parts))
	}
	large := body(ctx, freeBytes+parts*partBytes-1)
	read(large, freeBytes+parts*partBytes-1)
	if len(b.parts) != parts {
		t.Errorf("a body that fills the budget takes %d parts", len(b.parts))
	}

	full := body(ctx, freeBytes+1)
	if _, err := io.ReadAll(full); !errors.Is(err, errNoRoom) {
		t.Errorf("no room: %v", err)
	}
	gone, cancel := context.WithCancel(ctx)
	cancel()
	left := body(gone, freeBytes+1)
	if _, err := io.ReadAll(left); !errors.Is(err, context.Canceled) {
		t.Errorf("the peer is gone: %v", err)
	}
	time.AfterFunc(50*time.Millisecond, large.release)
	waited := body(ctx, freeBytes+1)
	read(waited, freeBytes+1)
	waited.release()
	waited.release()
	if len(b.parts) != 0 {
		t.Errorf("%d parts are left", len(b.parts))
	}
}

// Two bodies come together and need more than there is room for. They must not
// both wait for the other one and then both give up.
func TestBodiesGiveWay(t *testing.T) {
	const parts = heldBodies << 20 / partBytes
	b := newBudget(1 << 20)
	const size = freeBytes + parts*3/4*partBytes
	bodies := make([]*heldBody, 2)
	for i := range bodies {
		bodies[i] = b.hold(context.Background(), io.NopCloser(bytes.NewReader(make([]byte, size))), errNoRoom)
		if _, err := io.CopyN(io.Discard, bodies[i], freeBytes+parts/2*partBytes); err != nil {
			t.Fatal(err)
		}
	}
	if len(b.parts) != parts {
		t.Fatalf("%d parts are taken", len(b.parts))
	}
	errs := make(chan error)
	for _, body := range bodies {
		go func() {
			_, err := io.Copy(io.Discard, body)
			time.Sleep(20 * time.Millisecond) // the endpoint answers
			body.release()
			errs <- err
		}()
	}
	if a, b := <-errs, <-errs; !errors.Is(a, errNoRoom) || b != nil {
		t.Errorf("the first to end: %v, the other one: %v", a, b)
	}
}

// HTTP_PROXY does not choose where requests go.
func TestTransport(t *testing.T) {
	if newTransport().Proxy != nil {
		t.Error("the transport uses a proxy")
	}
}
