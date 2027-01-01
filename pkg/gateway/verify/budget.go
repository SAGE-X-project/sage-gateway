package verify

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"
)

const (
	// freeBytes of each body are not counted. So small messages pass also when
	// large ones use up the budget, and the number of connections bounds them.
	freeBytes = 64 << 10
	// partBytes is the unit in which the rest of a body is counted.
	partBytes = 1 << 20
	// heldBodies is how many bodies of the greatest size a budget has room for.
	heldBodies = 8
	// budgetWait is how long a body waits for room. Large bodies that come
	// together get through one after the other, without an error that the peer
	// could not trust.
	budgetWait = 2 * time.Second
)

// errBudget is returned by a body for which there is no room.
var errBudget error = budgetError{}

type budgetError struct{}

func (budgetError) Error() string { return "the bodies held at the same time are at their limit" }

// Unwrap makes it what the core knows as the limit of the host.
func (budgetError) Unwrap() error { return &http.MaxBytesError{} }

// budget bounds the bytes of the bodies that are in memory at the same time.
type budget chan struct{}

func newBudget(maxBody int64) budget {
	return make(budget, max(1, heldBodies*maxBody/partBytes))
}

// take waits for room for one more part.
func (b budget) take(ctx context.Context) error {
	select {
	case b <- struct{}{}:
		return nil
	default:
	}
	t := time.NewTimer(budgetWait)
	defer t.Stop()
	select {
	case b <- struct{}{}:
		return nil
	case <-t.C:
		return errBudget
	case <-ctx.Done():
		return ctx.Err()
	}
}

// heldBody counts what is read from a body, until release.
type heldBody struct {
	io.ReadCloser
	ctx    context.Context
	budget budget
	room   int // what can be read before the next part
	parts  int
	full   bool // there was no room
}

func (b budget) hold(ctx context.Context, body io.ReadCloser) *heldBody {
	return &heldBody{ReadCloser: body, ctx: ctx, budget: b, room: freeBytes}
}

func (h *heldBody) Read(p []byte) (int, error) {
	if h.room == 0 {
		if err := h.budget.take(h.ctx); err != nil {
			h.full = errors.Is(err, errBudget)
			return 0, err
		}
		h.parts++
		h.room = partBytes
	}
	n, err := h.ReadCloser.Read(p[:min(len(p), h.room)])
	h.room -= n
	return n, err
}

// release gives the room back. Nobody may read the body after it.
func (h *heldBody) release() {
	for ; h.parts > 0; h.parts-- {
		<-h.budget
	}
}
