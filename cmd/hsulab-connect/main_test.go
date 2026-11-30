package main

import (
	"bytes"
	"testing"
)

func TestRunArgumentHandling(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantCode int
	}{
		{name: "no args", args: nil, wantCode: 2},
		{name: "unknown", args: []string{"nope"}, wantCode: 2},
		{name: "help", args: []string{"help"}, wantCode: 0},
		{name: "api stub", args: []string{"api"}, wantCode: 1},
		{name: "relay stub", args: []string{"relay"}, wantCode: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			if got := run(tt.args, &out, &errOut); got != tt.wantCode {
				t.Fatalf("run(%v) = %d, want %d (stderr %q)", tt.args, got, tt.wantCode, errOut.String())
			}
		})
	}
}
