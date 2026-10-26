# Credits and sources

Licensing for ported code and lists is deferred (PLAN.md §8.3). Until then, this file
records where each idea, algorithm and list came from.

| What | Source | Where in Cerebro |
|---|---|---|
| Original Cerebro scripts, mutation methodology, "Hunting with weak signals" | Stairwell — https://stairwell.com/news/hunting-with-weak-signals/, https://github.com/stairwell-inc/threat-research/tree/main/cerebro-string-mutations | `legacy/`, Tier 1 transforms |
| FLIPFLOP 2-byte swap | APT29 FLIPFLOP, via Stairwell | `flipflop` |
| FALLCHILL encoding | Lazarus FALLCHILL — https://lifars.com/wp-content/uploads/2021/09/Lazarus.pdf | `fallchill` |
| frenchstack (stack-string hex patterns) | @notareverser — https://gist.github.com/notareverser/4f6b9c644d4fe517889b3fbb0b4271ca | `legacy/` (Tier 3 port in Phase 2) |
| bobstack (`mov [esp+x]` stack strings) | @bitsofbinary — https://bitsofbinary.github.io/yara/2023/04/05/100daysofyara-day-95.html | `legacy/` (Tier 3 port in Phase 2) |
| Hex / decimal encodings | @greglesnewich (g-les) | `legacy/` (Tier 2 in Phase 2) |
| Native modifiers, compat semantics | YARA-X — https://virustotal.github.io/yara-x/ (BSD-3-Clause) | Tier 0, `compat.ts` |
| YARA-X WASM build | `@virustotal/yara-x` (BSD-3-Clause), pinned 1.21.0 | validation and planted-sample scans |
| Windows API / DLL lists | Microsoft Windows API index — https://docs.microsoft.com/en-us/windows/win32/apiindex/windows-api-list | `lists/`, `common_*.txt` |
