// Command hsulab-connect runs the HsuLab Connect server components.
//
// The api and relay subcommands are stubs in phase C0; their behavior is
// implemented in S1 (api) and S4 (relay).
package main

import (
	"context"
	"fmt"
	"io"
	"os"
)

const usage = `usage: hsulab-connect <command>

commands:
  api      Connect control API (connect.hsulab.net)
  relay    Tunnel relay (relay.hsulab.net)
  migrate  Apply database migrations once and exit (idempotent)
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		_, _ = fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "api":
		if err := runAPI(context.Background(), os.Getenv, stderr); err != nil {
			_, _ = fmt.Fprintf(stderr, "hsulab-connect api: %v\n", err)
			return 1
		}
		return 0
	case "relay":
		if err := runRelay(context.Background(), os.Getenv, stderr); err != nil {
			_, _ = fmt.Fprintf(stderr, "hsulab-connect relay: %v\n", err)
			return 1
		}
		return 0
	case "migrate":
		if err := runMigrate(context.Background(), os.Getenv, stderr); err != nil {
			_, _ = fmt.Fprintf(stderr, "hsulab-connect migrate: %v\n", err)
			return 1
		}
		return 0
	case "-h", "--help", "help":
		_, _ = fmt.Fprint(stdout, usage)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "hsulab-connect: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}
