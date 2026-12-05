# cerebro.html (archived)

A single standalone page: open it in a browser, type strings, pick mutations, copy the YARA
rule. It needed no server or build. It was the first place Cerebro's x86 stack-string
patterns lived (frenchstack, bobstack and push chains; see [CREDITS.md](../../CREDITS.md)).

**Not maintained.** The Go tool at the top of this repository covers the same mutations and
many more, for many more processors, and checks its rules with YARA-X. The page performs no
such check, so treat its output as unverified.
