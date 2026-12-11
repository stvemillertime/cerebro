// Package validate checks generated rules with YARA-X.
//
// YARA-X is VirusTotal's Rust implementation of YARA; its command-line tool is `yr`.
// Cerebro targets YARA-X only. Classic YARA (`yara`, `yarac`) is never used.
package validate

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stvemillertime/cerebro/internal/diag"
)

// InstallURL is where to get the YARA-X command-line tool.
const InstallURL = "https://virustotal.github.io/yara-x/docs/intro/installation/"

// EnvPath names the environment variable that overrides the YARA-X location.
const EnvPath = "CEREBRO_YARA_X"

// Engine is a located YARA-X command-line tool.
type Engine struct {
	Path    string
	Version string        // e.g. "YARA-X 1.25.0"
	Timeout time.Duration // how long one run of the tool may take; 0 = as long as it takes
}

// EnvTimeout names the environment variable that sets how long one run of YARA-X may take.
const EnvTimeout = "CEREBRO_YARA_X_TIMEOUT"

// DefaultTimeout is how long one run of YARA-X may take when nothing says otherwise.
const DefaultTimeout = 10 * time.Minute

var versionRe = regexp.MustCompile(`yara-x\S*\s+(\d[\w.\-]*)`)

// probed remembers what a tool said its version was, so that a process that validates many
// times asks each tool once. A file replaced since then is asked again.
type probedKey struct {
	path string
	size int64
	mod  time.Time
}

var (
	probedMu sync.Mutex
	probed   = map[probedKey]Engine{}
)

func probe(path string) (*Engine, error) {
	var key probedKey
	if fi, err := os.Stat(path); err == nil {
		key = probedKey{path, fi.Size(), fi.ModTime()}
		probedMu.Lock()
		e, ok := probed[key]
		probedMu.Unlock()
		if ok {
			return &e, nil
		}
	}
	// Asked without the engine's limit, which is for compiling and scanning: a tool that
	// takes half a minute to say what it is, is not one to wait on.
	var out bytes.Buffer
	err := (&Engine{Timeout: 30 * time.Second}).run(context.Background(), func(ctx context.Context) *exec.Cmd {
		c := exec.CommandContext(ctx, path, "--version")
		c.Stdout, c.Stderr = &out, &out // one writer for both, as CombinedOutput has it
		return c
	})
	if err != nil {
		return nil, err
	}
	m := versionRe.FindStringSubmatch(strings.ToLower(out.String()))
	if m == nil {
		return nil, fmt.Errorf("%s is not YARA-X (its --version says %q)", path, strings.TrimSpace(out.String()))
	}
	e := Engine{Path: path, Version: "YARA-X " + m[1]}
	if key.path != "" {
		probedMu.Lock()
		probed[key] = e
		probedMu.Unlock()
	}
	return &e, nil
}

// Timeout reads how long one run of YARA-X may take from the environment.
func Timeout() (time.Duration, error) {
	v := strings.TrimSpace(os.Getenv(EnvTimeout))
	if v == "" {
		return DefaultTimeout, nil
	}
	if v == "0" {
		return 0, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("%s is %q, which is no length of time: give one such as 90s, 30m or 2h, or 0 for no limit", EnvTimeout, v)
	}
	return d, nil
}

// Find locates YARA-X: an explicit path, then $CEREBRO_YARA_X, then `yr` on PATH, then a
// `yara` on PATH that identifies itself as YARA-X. One run of it may take as long as
// $CEREBRO_YARA_X_TIMEOUT says, ten minutes if that is not set.
func Find(explicit string) (*Engine, error) {
	limit, err := Timeout()
	if err != nil {
		return nil, err
	}
	for _, p := range []string{explicit, os.Getenv(EnvPath)} {
		if p != "" {
			e, err := probe(p)
			if err != nil {
				return nil, fmt.Errorf("YARA-X command-line tool not usable at %s: %v", p, err)
			}
			e.Timeout = limit
			return e, nil
		}
	}
	for _, name := range []string{"yr", "yara"} {
		if p, err := exec.LookPath(name); err == nil {
			if e, err := probe(p); err == nil {
				e.Timeout = limit
				return e, nil
			}
		}
	}
	return nil, fmt.Errorf("YARA-X command-line tool (yr) not found on PATH; install it from %s or set %s. Classic YARA is not supported", InstallURL, EnvPath)
}

var headRe = regexp.MustCompile(`^(error|warning)(?:\[([^\]]+)\])?: (.*)$`)
var locRe = regexp.MustCompile(`^\s*--> .*?:(\d+):(\d+)`)

// parse reads YARA-X compiler output into diagnostics.
func parse(out string) []diag.Diagnostic {
	var ds []diag.Diagnostic
	for _, line := range strings.Split(out, "\n") {
		if m := headRe.FindStringSubmatch(line); m != nil {
			code := m[2]
			if code == "" {
				code = "yara-x"
			}
			ds = append(ds, diag.Diagnostic{Severity: m[1], Code: code, Message: m[3], Origin: "yara-x"})
		} else if m := locRe.FindStringSubmatch(line); m != nil && len(ds) > 0 && ds[len(ds)-1].Line == 0 {
			ds[len(ds)-1].Line, _ = strconv.Atoi(m[1])
			ds[len(ds)-1].Column, _ = strconv.Atoi(m[2])
		}
	}
	return ds
}

// Check compiles a rules file and returns the compiler's errors and warnings. Rules must
// be a real file: YARA-X silently ignores rules given through a pipe.
func (e *Engine) Check(path string) ([]diag.Diagnostic, error) {
	var out bytes.Buffer
	err := e.run(context.Background(), func(ctx context.Context) *exec.Cmd {
		c := exec.CommandContext(ctx, e.Path, "check", path)
		c.Stdout, c.Stderr = &out, &out // one writer for both, as CombinedOutput has it
		return c
	})
	ds := parse(out.String())
	if _, isExit := err.(*exec.ExitError); err != nil && !isExit {
		return ds, err
	}
	if err != nil && len(ds) == 0 {
		return ds, fmt.Errorf("YARA-X failed: %s", strings.TrimSpace(out.String()))
	}
	return ds, nil
}

// CheckSource writes the source to a temporary file and compiles it.
func (e *Engine) CheckSource(src string) ([]diag.Diagnostic, error) {
	dir, err := tempDir("cerebro-")
	if err != nil {
		return nil, err
	}
	defer removeDir(dir)
	path := filepath.Join(dir, "rules.yar")
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		return nil, err
	}
	return e.Check(path)
}

// fired runs the rules over every file in dir and returns, per file name, the rules that
// matched it.
func (e *Engine) fired(ctx context.Context, rulesPath, dir string) (map[string]map[string]bool, error) {
	var stdout, stderr bytes.Buffer
	err := e.run(ctx, func(ctx context.Context) *exec.Cmd {
		cmd := exec.CommandContext(ctx, e.Path, "scan", "-o", "ndjson", "--disable-console-logs", rulesPath, dir)
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		return cmd
	})
	if errors.Is(err, errStopped) || errors.As(err, new(timedOut)) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("YARA-X scan failed: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	out := map[string]map[string]bool{}
	sc := bufio.NewScanner(&stdout)
	sc.Buffer(make([]byte, 1<<20), 1<<28)
	for sc.Scan() {
		var rec struct {
			Path  string `json:"path"`
			Rules []struct {
				Identifier string `json:"identifier"`
			} `json:"rules"`
		}
		if json.Unmarshal(sc.Bytes(), &rec) != nil || rec.Path == "" {
			continue
		}
		name := filepath.Base(rec.Path)
		if out[name] == nil {
			out[name] = map[string]bool{}
		}
		for _, r := range rec.Rules {
			out[name][r.Identifier] = true
		}
	}
	return out, sc.Err()
}

// scan runs the rules over every file in dir and returns, per file name, the set of
// "rule\x00$pattern" pairs that matched, and what the compiler wrote about the rules: a
// scan compiles them as a check does, and prints the same warnings.
func (e *Engine) scan(ctx context.Context, rulesPath, dir string) (map[string]map[string]bool, string, error) {
	var stdout, stderr bytes.Buffer
	err := e.run(ctx, func(ctx context.Context) *exec.Cmd {
		cmd := exec.CommandContext(ctx, e.Path, "scan", "-s", "-o", "ndjson", "--disable-console-logs", "--max-matches-per-pattern", "1", rulesPath, dir)
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		return cmd
	})
	if errors.Is(err, errStopped) || errors.As(err, new(timedOut)) {
		return nil, "", err
	}
	if err != nil {
		return nil, stderr.String(), fmt.Errorf("YARA-X scan failed: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	hits := map[string]map[string]bool{}
	sc := bufio.NewScanner(&stdout)
	sc.Buffer(make([]byte, 1<<20), 1<<28)
	for sc.Scan() {
		var rec struct {
			Path  string `json:"path"`
			Rules []struct {
				Identifier string `json:"identifier"`
				Strings    []struct {
					Identifier string `json:"identifier"`
				} `json:"strings"`
			} `json:"rules"`
		}
		if json.Unmarshal(sc.Bytes(), &rec) != nil || rec.Path == "" {
			continue
		}
		name := filepath.Base(rec.Path)
		if hits[name] == nil {
			hits[name] = map[string]bool{}
		}
		for _, r := range rec.Rules {
			for _, s := range r.Strings {
				hits[name][r.Identifier+"\x00"+s.Identifier] = true
			}
		}
	}
	return hits, stderr.String(), sc.Err()
}
