//go:build unix

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The test binary is cerebro itself when it is run with CEREBRO_TEST_MAIN set.
func TestMain(m *testing.M) {
	if os.Getenv("CEREBRO_TEST_MAIN") != "" {
		main()
		return
	}
	os.Exit(m.Run())
}

// A run that is interrupted or told to end while yr is working stops yr, removes its
// samples and exits with the signal's code. yr here is a stand-in that never finishes.
func TestASignalStopsYRAndRemovesTheSamples(t *testing.T) {
	for _, c := range []struct {
		sig  syscall.Signal
		code int
	}{{syscall.SIGINT, 130}, {syscall.SIGTERM, 143}} {
		dir, tmp := t.TempDir(), t.TempDir()
		pids := filepath.Join(dir, "pids")
		if err := os.Mkdir(pids, 0o700); err != nil {
			t.Fatal(err)
		}
		yr := filepath.Join(dir, "yr")
		script := "#!/bin/sh\ncase \"$1\" in --version) echo 'yara-x-cli 1.25.0'; exit 0;; esac\n: > '" + pids + "'/$$\nexec sleep 60\n"
		if err := os.WriteFile(yr, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(dir, "rules.yar")
		cmd := exec.Command(os.Args[0], "gen", "-s", "VirtualAlloc", "-s", "kernel32.dll", "--condition", "all", "--yara-x", yr, "-o", out)
		cmd.Env = append(os.Environ(), "CEREBRO_TEST_MAIN=1", "TMPDIR="+tmp)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		running := func() []os.DirEntry { es, _ := os.ReadDir(pids); return es }
		for start := time.Now(); len(running()) < 2; time.Sleep(20 * time.Millisecond) { // the check and the scan, side by side
			if time.Since(start) > 20*time.Second {
				_ = cmd.Process.Kill()
				t.Fatalf("%v: yr was not run: %s", c.sig, stderr.String())
			}
		}
		if es, _ := os.ReadDir(tmp); len(es) == 0 {
			t.Errorf("%v: no samples were written before the signal: the test tests nothing", c.sig)
		}
		_ = cmd.Process.Signal(c.sig)
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case <-done: //nolint:errcheck // a process stopped by a signal ends with an error: that it ended is what is tested
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
			t.Fatalf("%v: cerebro went on waiting for yr", c.sig)
		}
		if code := cmd.ProcessState.ExitCode(); code != c.code || !strings.Contains(stderr.String(), "cerebro: stopped by") {
			t.Errorf("%v: exit %d, stderr %q", c.sig, code, stderr.String())
		}
		for _, e := range running() {
			pid, _ := strconv.Atoi(e.Name())
			deadline := time.Now().Add(3 * time.Second)
			for syscall.Kill(pid, 0) == nil && time.Now().Before(deadline) {
				time.Sleep(20 * time.Millisecond)
			}
			if syscall.Kill(pid, 0) == nil {
				t.Errorf("%v: yr (process %d) was left running", c.sig, pid)
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
		if es, _ := os.ReadDir(tmp); len(es) != 0 {
			t.Errorf("%v: %d entries left in the temporary directory, the first %s", c.sig, len(es), es[0].Name())
		}
		if _, err := os.Stat(out); err == nil {
			t.Errorf("%v: rules were written by a run that was stopped", c.sig)
		}
	}
}
