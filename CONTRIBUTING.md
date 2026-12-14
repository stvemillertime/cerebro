# Contributing

Bug reports, new mutations, alphabets, default keys and architectures are welcome. Open an
issue first for anything larger than a fix, so the approach can be agreed before you write it.
Security problems go through [SECURITY.md](SECURITY.md), not public issues.

## Ground rules

- **YARA-X only.** Rules are written for YARA-X and validated with its command-line tool
  (`yr`). Compatibility with classic YARA is not a goal.
- **Let YARA-X do the fan-out.** A mutation earns a pattern only when no modifier can express
  it. Single-byte XOR is `xor`, case variants are `nocase`, base64 alignments are `base64`.
- **Every source is credited.** A mutation carries `Refs` (the write-up, specification or
  test-vector source), and [CREDITS.md](CREDITS.md) gets a row. Alphabets, keys and test
  vectors need a source someone else can check; nothing from memory.
- **Nothing of one malware family.** A key, a fixed chain of steps or a transform that
  only one family uses does not go in: it is a guess that helps nobody else, and it belongs
  in `-t`. A key goes into `CommonKeys` (`internal/transform/keys.go`)
  when anybody might have typed it: a magic number, a filler constant.
  The base64 alphabets in `internal/transform/familydata.go` are the one exception; they
  are taken by name and no set may use them (`TestNoFamilyData`). One more needs the
  family, the report, a check character for character against the report, and a known
  answer in `familyVectors` (`internal/pipeline/alphabet_test.go`). A hash seed or final XOR
  that public sources give from samples goes in `seededHashes` in `internal/sets/sets.go`,
  which is part of the `hash` set, with a value its source publishes in
  `internal/pipeline/hash_test.go`.
- **Say what a pattern cannot do.** If it matches only at the start of the data, set
  `Align` and write `Limits`.
- **No dependencies** beyond the standard library without discussion. The tool stays one static binary.
- **Nothing private** in code, tests, fixtures or documentation: no personal paths,
  usernames, hostnames or samples of real malware.

## Building and testing

```sh
go build -o cerebro ./cmd/cerebro
gofmt -l cmd internal lists          # must print nothing
go vet ./...
golangci-lint run ./...              # must report no issues (.golangci.yml)
go test ./...                                   # the quick run: seconds
CEREBRO_FULL_TESTS=1 go test -timeout 25m ./... # the full run, before you open a pull request: about a minute
```

The quick run compiles and self-tests every mutation once, over one input. The full run,
which CI and the release build use, covers every set, architecture and awkward input.

Install YARA-X (`yr` on your `PATH`) before running the tests. Without it the tests that
compile and scan are skipped, and those are the ones that matter most; set
`CEREBRO_REQUIRE_YARA_X=1` to turn a missing `yr` into a failure, as CI does. On a pull
request CI also runs the tests without YARA-X on Windows. Once a week it runs them on
macOS too, and the quick tests under the race detector (`go test -race ./...`): run that
yourself when you change code that runs in parallel.

A test that checks a mutation must take its expected bytes from somewhere other than the
code under test: a published vector, the standard library, Python, compiler or
assembler output. Comparing a pattern with the transform that wrote it shows nothing; nor
does the self-test, which scans each pattern against a sample built from its own bytes.

## Adding a mutation

A mutation is a `Transform` registered in `internal/transform/`. Look at
`internal/transform/rearrange.go` for small ones.

1. **Register it** in the file for its family with `register(&Transform{…})`:
   `ID` (lower case, stable for ever: it is part of the [compatibility surface](README.md#compatibility)),
   `Family`, `Kind` (`Bytes`, `Modifier` or `Emitter`), `Label`, `Desc`, `Refs`, `Params`,
   `Align`, and `Limits` and `MinLen` where they apply.
2. **Give it `Examples`**: known answers taken from the specification or computed with an
   independent implementation (Python's standard library), not with the code
   under test. `TestExamples` runs every one, and `cerebro describe` and
   `docs/transforms.md` show them.
3. **Put it in a set** in `internal/sets/sets.go` if it belongs in one. A step that
   multiplies patterns (a key range) does not belong in `default`. `TestSetsResolveCleanly`
   checks every set.
4. **Test what is particular to it**: a round trip if it can be decoded, one variant per
   key in a range, the pattern found inside a longer encoded buffer when `Align` is `any`
   (see `internal/pipeline/decoded_test.go`).
5. **Run the kitchen sink.** `TestKitchenSinkAgainstYaraX` runs every registered mutation
   and every set over awkward inputs, compiles the rules with YARA-X and scans a planted
   sample for every pattern. It must pass with no compile error and no missed sample.
6. **Regenerate the reference**: `go run ./cmd/cerebro docs > docs/transforms.md`.
   `TestReferenceIsCurrent` fails if it is stale.
7. **Credit the source** in `CREDITS.md`.

If a change alters generated rules on purpose, regenerate `testdata/golden/` (see
`TestGolden`) and say so in the pull request. `testdata/parity/` is output captured from
the archived TypeScript version and is not regenerated.

## Adding an architecture or a stack-string form

Instruction encodings live in `internal/arch/` as bit-level templates, one file per
processor family; the emitter is shared. A new processor is a table plus fixtures:

- the table entry, with a reference to the architecture manual;
- known-answer bytes in `TestAssemblerKnownAnswers`, taken from a real assembler;
- compiler-output fixtures: add the target to `testdata/stackstrings/build.sh`, run it
  (it needs a full LLVM or Docker), and commit the object files and listings it writes.
  `TestPatternsMatchCompilerOutput` and `TestStackRulesAgainstCompiledFixtures` then check
  the generated rules against what a compiler emits;
- if the table has push or callover, which no compiler writes: hand-written sources in
  `testdata/stackstrings/asm/src/`, the target in its `build.sh` (run with `--docker`), and
  the architecture in `TestStackSetFindsHandWrittenForms`, which fails until it is there.

YARA-X has matching limits that the stack-string patterns work around; read
[`testdata/yarax/README.md`](testdata/yarax/README.md) before changing jumps or alternations.

## Adding or changing a wordlist

A built-in list is a file in `lists/` of one string a line, each once, with a source in
`CREDITS.md` that someone else can check. `TestBuiltInListsAreClean` and
`TestBuiltInListsHoldNoShortNames` say what a list may hold.

The lists of Windows functions are not edited by hand. Each is an entry in
`lists/gen/table.go`: the namespaces of Microsoft's Win32 metadata whose functions it
holds, and the further names it adds. With a checkout of
[win32json](https://github.com/marlersoft/win32json), of
[mingw-w64](https://github.com/mingw-w64/mingw-w64), of
[capa-rules](https://github.com/mandiant/capa-rules) for the lists that take names from
its rules, and a release of the [Linux man-pages](https://www.kernel.org/doc/man-pages/)
unpacked, this writes them:

```sh
go run ./lists/gen -win32json DIR -mingw DIR -capa DIR -manpages DIR
```

A name goes in as its library exports it (`CreateServiceA`, not `CreateService`), and
only if one of the two sources holds it. Name the versions you ran it on in `CREDITS.md`.

The same command writes the lists of Windows strings that are not functions. Two come from
the string constants of the metadata (`windows_privilege_names`, and the `REGSTR_PATH_`
part of `windows_registry_keys`). The others are selections, and each has a file in
`lists/sources/`: a string, a tab, and the address of a page of Microsoft's documentation
that holds the string. To add a string, add its line there, and then

```sh
go run ./lists/gen -verify
```

fetches every page and names the strings their pages do not hold. A page holds a string
when its text has it, in either case; a command of several words (`taskkill /f /im`) also
when the page has each word on its own. A string that no page holds stays out, however
well known it is: write in the pull request which ones you looked for. One spelling of a
string is enough, since Windows reads these in either case.

The lists for macOS are written the same way, from `lists/sources/`. Their sources are
files of Apple's open source at a tag (the address of the raw file), pages of Apple's
documentation, and, for what has no address, files of the macOS SDK: a manual page
(`usr/share/man/man1/launchctl.1`) or a header (`usr/include/util.h`), named by its path
under the SDK. On a Mac,

```sh
go run ./lists/gen -verify -sdk "$(xcrun --show-sdk-path)"
```

reads those too; without `-sdk` they are counted and not checked. Names of functions keep
their case (`execvp` and `execvP` are two).

The two lists of Linux functions are entries of the same table. `linux_syscalls` is the
table of syscalls(2) as it stands. A name added to `linux_libc_functions` must have a page
in section 2 or 3 of the manual, or the command refuses it.

## Pull requests

- One change per pull request, with the tests that show it works.
- CI runs `gofmt`, `go vet`, the linter, the whole test suite with YARA-X installed, an
  end-to-end run of the built binary, and the tests on Windows. It must be green.
- By contributing you agree that your contribution is released under the
  [MIT licence](LICENSE).

`archive/` holds the earlier Python, TypeScript and HTML versions for reference. They are
not maintained; changes there are not accepted.

## Releases

Maintainers only. A release is a `vX.Y.Z` tag on `main`; pushing it runs
`.github/workflows/release.yml`, which tests the commit and has GoReleaser build the
binaries and a draft release. Check the draft, then publish it. What must not change
between minor versions is listed under [Compatibility](README.md#compatibility).
