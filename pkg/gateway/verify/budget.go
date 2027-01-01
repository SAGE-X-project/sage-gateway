package verify

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"time"
)

const (
	// freeBytes of each body are not counted. So small messages pass also when
	// large ones use up the budget, and the number of connections bounds them.
	freeBytes = 64 << 10
	// partBytes is the unit in which the rest of a body is counted. A body takes
	// a part before the bytes come, so a sender can reserve this much for free.
	partBytes = 64 << 10
	// heldBodies is how many bodies of the greatest size a budget has room for.
	heldBodies = 8
	// A body waits for room between 1 and 3 seconds. When many large bodies come
	// together, each has a part of what it needs when the room runs out. If all
	// gave up at the same time, none would get through. So one after the other
	// gives up, and the rest get its room.
	minWait   = time.Second
	waitStep  = 125 * time.Millisecond
	waitSteps = 16
)

// errBudget is what a budget without room returns.
var errBudget = errors.New("the bodies held at the same time are at their limit")

// budget bounds the bytes of the bodies that are in memory at the same time.
type budget struct {
	parts  chan struct{}
	bodies atomic.Uint32 // so far, for their different waits
}

func newBudget(maxBody int64) *budget {
	return &budget{parts: make(chan struct{}, max(1, heldBodies*maxBody/partBytes))}
}

// take waits for room for one more part.
func (b *budget) take(ctx context.Context, wait time.Duration) error {
	select {
	case b.parts <- struct{}{}:
		return nil
	default:
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case b.parts <- struct{}{}:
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
	budget *budget
	wait   time.Duration
	room   int // what can be read before the next part
	parts  int
	noRoom error // what Read returns when there is no room
}

func (b *budget) hold(ctx context.Context, body io.ReadCloser, noRoom error) *heldBody {
	wait := minWait + time.Duration(b.bodies.Add(1)%waitSteps)*waitStep
	return &heldBody{ReadCloser: body, ctx: ctx, budget: b, wait: wait, room: freeBytes, noRoom: noRoom}
}

func (h *heldBody) Read(p []byte) (int, error) {
	if h.room == 0 {
		if err := h.budget.take(h.ctx, h.wait); errors.Is(err, errBudget) {
			return 0, h.noRoom
		} else if err != nil {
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
		<-h.budget.parts
	}
}
