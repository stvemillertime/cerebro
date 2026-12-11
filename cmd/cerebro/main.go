// Command cerebro generates YARA-X rules that detect mutated and encoded forms of strings.
package main

import (
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"

	"github.com/stvemillertime/cerebro/internal/cli"
	"github.com/stvemillertime/cerebro/internal/validate"
)

// untilStopped writes to w until the process has been told to end. What a run reports
// after that is the failure of the tools the signal stopped, which is no failure of theirs.
type untilStopped struct {
	w       io.Writer
	stopped *atomic.Bool
}

func (u untilStopped) Write(p []byte) (int, error) {
	if u.stopped.Load() {
		return len(p), nil
	}
	return u.w.Write(p)
}

func main() {
	// Told to end, cerebro ends YARA-X as well and removes the samples it wrote for it, and
	// the rules files it had not yet put in place, which the signal alone leaves behind. The exit code is the shell's for the signal.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	var stopped atomic.Bool
	go func() {
		s := <-sig
		// Set before YARA-X is stopped: the run then sees its tools fail and comes to its
		// own end, with its own exit code, while the cleaning up here is still under way.
		// From here on the exit is this one.
		stopped.Store(true)
		validate.Stop()
		cli.Abandon()
		fmt.Fprintf(os.Stderr, "cerebro: stopped by %s\n", s)
		if s == syscall.SIGTERM {
			os.Exit(143)
		}
		os.Exit(130)
	}()
	code := cli.Run(os.Args[1:], os.Stdin, untilStopped{os.Stdout, &stopped}, untilStopped{os.Stderr, &stopped})
	if stopped.Load() {
		select {} // the signal's goroutine ends the process
	}
	os.Exit(code)
}
