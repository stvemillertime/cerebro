// Package lists embeds the curated wordlists so the binary is self-contained.
package lists

import "embed"

// FS holds every *.txt wordlist in this directory.
//
//go:embed *.txt
var FS embed.FS
