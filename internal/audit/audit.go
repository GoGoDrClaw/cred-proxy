// Package audit provides an async audit log writer that keeps write latency
// off the proxy hot path.
package audit

import (
	"context"
	"log/slog"

	"github.com/GoGoDrClaw/cred-proxy/internal/model"
	"github.com/GoGoDrClaw/cred-proxy/internal/store"
)

const bufferSize = 1024

// Writer accepts audit entries on a channel and batch-inserts them into the
// store in a background goroutine.
type Writer struct {
	ch    chan *model.AuditEntry
	store store.Store
	done  chan struct{}
}

// NewWriter creates a Writer and starts the background drain goroutine.
// Call Close to flush the buffer and stop the goroutine.
func NewWriter(s store.Store) *Writer {
	w := &Writer{
		ch:    make(chan *model.AuditEntry, bufferSize),
		store: s,
		done:  make(chan struct{}),
	}
	go w.drain()
	return w
}

// Write enqueues an audit entry for async insertion. It never blocks the caller;
// if the buffer is full the entry is dropped and a warning is logged.
func (w *Writer) Write(e *model.AuditEntry) {
	select {
	case w.ch <- e:
	default:
		slog.Warn("audit buffer full, dropping entry",
			"agent_id", e.AgentID,
			"secret_id", e.SecretID,
		)
	}
}

// Close flushes remaining entries and stops the drain goroutine. It blocks
// until the flush is complete.
func (w *Writer) Close() {
	close(w.ch)
	<-w.done
}

// drain reads from the channel and writes entries to the store until the
// channel is closed.
func (w *Writer) drain() {
	defer close(w.done)
	for e := range w.ch {
		if err := w.store.WriteAudit(context.Background(), e); err != nil {
			slog.Error("audit write failed", "err", err,
				"agent_id", e.AgentID, "secret_id", e.SecretID)
		}
	}
}
