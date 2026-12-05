# Security policy

## Reporting a vulnerability

Please report security problems privately, not in a public issue. Use GitHub's private
reporting on this repository: **Security → Report a vulnerability**
(<https://github.com/stvemillertime/cerebro/security/advisories/new>).

Say what you found, the Cerebro version (`cerebro version`), and the smallest command or
input that shows it. You should get a first answer within a week. Please allow time for a
fix to be released before you publish details.

## Supported versions

Fixes are made on the latest release only.

## What counts

Cerebro is a local command-line tool. It reads strings, wordlists and key files you give
it, writes rule files, and, when the YARA-X command-line tool (`yr`) is installed, runs it
on temporary files it has just written (and, for `cerebro check`, on the rule files you name). It makes no network connections. Things worth
reporting include:

- input (a string, a wordlist, a keys file, a pipeline) that makes Cerebro write outside
  the output path you gave, run a program other than the YARA-X tool you pointed it at, or
  put text into a rule that YARA-X reads as something other than the pattern or meta value
  it was meant to be;
- a crash or runaway memory use from small input;
- a problem in the release binaries or the way they are built.

A rule that matches too much, too little, or not at all is a bug, not a vulnerability:
please open an ordinary issue.

## What the tool is for

Cerebro is for detection engineering. It writes YARA-X rules, and the encoded forms of
strings you supply so the rules can find them. The cipher mutations use published
algorithms and keys that are already public (all-zero keys, common passwords, textbook
example keys); see [CREDITS.md](CREDITS.md).
