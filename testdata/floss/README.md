# FLOSS result documents

Fixtures for `cerebro gen --from-floss`.

- `floss-go.x64.json`, `floss-go.arm.json`, `floss-go.arm64.json`: what `floss-go -j`
  (0.1.0-dev) wrote for three of this repository's own compiled fixtures, which build one
  string on the stack: `../stackstrings/obj/x64/chars.O0.o`, `../stackstrings/obj/arm/chars.O0.o`
  and `../stackstrings/opt/arm64/volatile.O2.o`. Made with
  `floss-go -j FILE > floss-go.NAME.json`, run from the repository root.
- `floss.json`: a document in the layout of FLARE FLOSS's `-j` output, written by hand
  from `floss/results.py` (`ResultDocument`) of
  [flare-floss](https://github.com/mandiant/flare-floss). It is of no file: its strings
  are made up, to show each kind (stack, tight, decoded, static) and a stack string that
  is among the static strings too. FLOSS documents name no architecture.
