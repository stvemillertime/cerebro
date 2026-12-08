// Command cerebro generates YARA-X rules that detect mutated and encoded forms of strings.
package main

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/stvemillertime/cerebro/internal/cli"
	"github.com/stvemillertime/cerebro/internal/validate"
)

func main() {
	// Told to end, cerebro ends YARA-X as well and removes the samples it wrote for it, and
	// the rules files it had not yet put in place, which the signal alone leaves behind. The exit code is the shell's for the signal.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		s := <-sig
		validate.Stop()
		cli.Abandon()
		fmt.Fprintf(os.Stderr, "cerebro: stopped by %s\n", s)
		if s == syscall.SIGTERM {
			os.Exit(143)
		}
		os.Exit(130)
	}()
	os.Exit(cli.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
