// Package eventlog sends what net/http writes to a log.Logger to the tracer of
// the core. Such a line can quote a stranger.
package eventlog

import (
	"context"
	"log"
	"strings"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/obs"
)

// New returns a logger whose lines become events of stage s with an unverified
// detail, so they are escaped and cut.
func New(settings core.Settings, s obs.Stage) *log.Logger {
	return log.New(writer{settings, s}, "", 0)
}

type writer struct {
	settings core.Settings
	stage    obs.Stage
}

func (w writer) Write(line []byte) (int, error) {
	w.settings.Trace(context.Background(), obs.Event{
		Outcome: obs.OutcomeDiagnostic, Stage: w.stage, Detail: obs.Unverified(strings.TrimSuffix(string(line), "\n")),
	})
	return len(line), nil
}
