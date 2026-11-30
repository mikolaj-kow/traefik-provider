package traefik_provider

import (
	"bytes"
	"log"
	"sync"
	"testing"
)

// logCapture keeps log.Writer() reads race-free: httptest servers write to the
// default logger from their own goroutines while a test inspects the output.
// Mirrors the internal package's logCapture so root-package tests behave the
// same way under go test -race.
type logCapture struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *logCapture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.buf.Write(p)
}

func (c *logCapture) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.buf.String()
}

// captureLogs redirects the standard logger for one test and restores it.
func captureLogs(t *testing.T) *logCapture {
	t.Helper()

	out := &logCapture{}
	old := log.Writer()
	log.SetOutput(out)
	t.Cleanup(func() { log.SetOutput(old) })

	return out
}
