package main

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

type warnCounter struct{ n int }

func (w *warnCounter) Warn(string, ...any) { w.n++ }

// A refused dial is retried until the wait ends, then reported; the migration never starts.
func TestWaitForDatabaseRetriesRefusedDial(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close() // nothing listens: every dial is refused
	w := &warnCounter{}
	start := time.Now()
	err = waitForDatabase(context.Background(), "postgres://u:p@"+addr+"/db?sslmode=disable&connect_timeout=1", 1600*time.Millisecond, w)
	if err == nil || !strings.Contains(err.Error(), "database not reachable") {
		t.Fatalf("want not-reachable error, got %v", err)
	}
	if w.n < 1 {
		t.Fatalf("want at least one retry, got %d", w.n)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("wait overran: %s", time.Since(start))
	}
}

// A canceled context ends the wait at once.
func TestWaitForDatabaseStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := waitForDatabase(ctx, "postgres://u:p@127.0.0.1:1/db?sslmode=disable", time.Minute, &warnCounter{})
	if err == nil {
		t.Fatal("want error on canceled context")
	}
}
