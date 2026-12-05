// Command h1ctl is a security-first CLI and TUI for the HackerOne Hacker API,
// built for use alongside AI coding agents. It is unofficial and not
// affiliated with HackerOne.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"github.com/Aero123421/h1ctl/internal/cli"
)

// Stamped by the release build: -ldflags "-X main.version=... -X main.commit=... -X main.date=...".
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() { os.Exit(run()) }

// run executes h1ctl and maps every outcome to a documented exit code. A
// panic would otherwise exit with Go's status 2, which h1ctl reserves for
// invalid arguments; it is reported on stderr (stdout keeps at most one JSON
// envelope) and mapped to 1, "internal error".
func run() (code int) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "h1ctl: internal error: %v\n%s", r, debug.Stack())
			code = cli.ExitInternal
		}
	}()
	// A write to a stdout pipe nobody reads must come back as an error that
	// h1ctl reports (exit 1, with the call's outcome still audited), not
	// kill the process by SIGPIPE halfway through.
	signal.Ignore(syscall.SIGPIPE)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	// Release signal interception on the first Ctrl+C so a second Ctrl+C always
	// terminates immediately even if a blocking OS keychain or lock call hangs.
	go func() {
		<-ctx.Done()
		stop()
	}()
	return cli.Run(ctx, cli.OSEnv(cli.BuildInfo{Version: version, Commit: commit, Date: date}))
}
