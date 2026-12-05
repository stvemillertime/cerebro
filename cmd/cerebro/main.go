// Command cerebro generates YARA-X rules that detect mutated and encoded forms of strings.
package main

import (
	"os"

	"github.com/stvemillertime/Cerebro-NG/internal/cli"
)

func main() { os.Exit(cli.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }
