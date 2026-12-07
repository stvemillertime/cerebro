//go:build unix

package validate

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stvemillertime/cerebro/internal/ir"
)

// hungYR writes a stand-in for yr that says it is YARA-X and then never finishes a check
// or a scan. Each run leaves a file named for its process in the directory returned.
func hungYR(t *testing.T) (path, pids string) {
	t.Helper()
	dir := t.TempDir()
	pids = filepath.Join(dir, "pids")
	if err := os.Mkdir(pids, 0o700); err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(dir, "yr")
	script := "#!/bin/sh\ncase \"$1\" in --version) echo 'yara-x-cli 1.25.0'; exit 0;; esac\n: > '" + pids + "'/$$\nexec sleep 60\n"
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return path, pids
}

// stopped waits for every process that left its name in pids to be gone, and reports the
// ones that are not.
func stopped(t *testing.T, pids string) {
	t.Helper()
	es, _ := os.ReadDir(pids)
	if len(es) == 0 {
		t.Error("the stand-in for yr was never run")
	}
	for _, e := range es {
		pid, _ := strconv.Atoi(e.Name())
		deadline := time.Now().Add(3 * time.Second)
		for syscall.Kill(pid, 0) == nil && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if syscall.Kill(pid, 0) == nil {
			t.Errorf("yr (process %d) was left running", pid)
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}
}

func leftovers(t *testing.T, tmp string) {
	t.Helper()
	es, _ := os.ReadDir(tmp)
	for _, e := range es {
		if strings.HasPrefix(e.Name(), "cerebro-") {
			t.Errorf("%s was left in the temporary directory", e.Name())
		}
	}
}

// A yr that hangs is stopped after the time allowed, the call says so, and nothing is
// left behind: no process, no samples.
func TestAHungYRIsStopped(t *testing.T) {
	path, pids := hungYR(t)
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	e := &Engine{Path: path, Version: "YARA-X 1.25.0", Timeout: 300 * time.Millisecond}
	rule := func(cond string) string {
		return "rule r {\n  strings:\n    $a = \"kernel32.dll\"\n  condition:\n    " + cond + "\n}\n"
	}
	targets := []Target{{Rule: "r", ID: "$a", Pattern: ir.Pattern{Kind: ir.Text, Value: []byte("kernel32.dll")}}}
	within := func(name string, f func() error) {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- f() }()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "did not finish within 300ms") || !strings.Contains(err.Error(), EnvTimeout) {
				t.Errorf("%s: %v", name, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: still waiting for a yr that hangs", name)
		}
	}
	within("check", func() error { _, err := e.CheckSource(rule("any of them")); return err })
	within("self-test", func() error { _, err := e.SelfTest(rule("any of them"), targets); return err })
	within("check and self-test, one compilation", func() error { return e.CheckAndSelfTest(rule("any of them"), "", targets).Err })
	within("check and self-test, two compilations", func() error { return e.CheckAndSelfTest(rule("all of them"), rule("any of them"), targets).Err })
	stopped(t, pids)
	leftovers(t, tmp)
}

// The time allowed comes from the environment, and a value that is no duration is an
// error, not a run without a limit.
func TestTimeoutFromTheEnvironment(t *testing.T) {
	path, _ := hungYR(t)
	t.Setenv(EnvTimeout, "90s")
	if e, err := Find(path); err != nil || e.Timeout != 90*time.Second {
		t.Errorf("90s: %+v, %v", e, err)
	}
	t.Setenv(EnvTimeout, "0")
	if e, err := Find(path); err != nil || e.Timeout != 0 {
		t.Errorf("0, no limit: %+v, %v", e, err)
	}
	t.Setenv(EnvTimeout, "soon")
	if _, err := Find(path); err == nil || !strings.Contains(err.Error(), EnvTimeout) {
		t.Errorf("soon: %v", err)
	}
	t.Setenv(EnvTimeout, "")
	if e, err := Find(path); err != nil || e.Timeout != DefaultTimeout {
		t.Errorf("unset: %+v, %v", e, err)
	}
}
