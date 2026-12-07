package validate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"time"
)

// work is everything of this process that outlives a call if the process is stopped in
// the middle of one: the runs of YARA-X under way, and the directories of rules and
// samples written for them.
var work = struct {
	sync.Mutex
	ctx     context.Context
	cancel  context.CancelFunc
	running sync.WaitGroup
	dirs    map[string]bool
	stopped bool
}{dirs: map[string]bool{}}

func init() { work.ctx, work.cancel = context.WithCancel(context.Background()) }

// errStopped is what a call gives once Stop has been called.
var errStopped = errors.New("stopped")

// Stop ends every run of YARA-X under way and removes every directory of rules and
// samples, and lets no more be started or made. It is for a process that has been told
// to end: it returns when the tools are gone, or after a few seconds if one will not go.
func Stop() {
	work.Lock()
	work.stopped = true
	work.Unlock()
	work.cancel()
	gone := make(chan struct{})
	go func() {
		work.running.Wait()
		close(gone)
	}()
	select {
	case <-gone:
	case <-time.After(5 * time.Second):
	}
	work.Lock()
	defer work.Unlock()
	for dir := range work.dirs {
		// A sample that was being written when the directory went can bring it back.
		for try := 0; try < 5; try++ {
			_ = os.RemoveAll(dir) // whether it went is looked at below
			if _, err := os.Stat(dir); err != nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
}

// stopping reports whether Stop has been called.
func stopping() bool {
	work.Lock()
	defer work.Unlock()
	return work.stopped
}

// tempDir makes a directory for rules and samples. The caller removes it with cleanup.
func tempDir(pattern string) (string, error) {
	work.Lock()
	defer work.Unlock()
	if work.stopped {
		return "", errStopped
	}
	dir, err := os.MkdirTemp("", pattern)
	if err == nil {
		work.dirs[dir] = true
	}
	return dir, err
}

func removeDir(dir string) {
	_ = os.RemoveAll(dir) // what stays is in the system's temporary directory
	work.Lock()
	delete(work.dirs, dir)
	work.Unlock()
}

// run runs YARA-X to its end, for no longer than the engine allows. A tool that takes
// longer is killed, and the error says so.
func (e *Engine) run(ctx context.Context, cmd func(context.Context) *exec.Cmd) error {
	work.Lock()
	if work.stopped {
		work.Unlock()
		return errStopped
	}
	work.running.Add(1)
	work.Unlock()
	defer work.running.Done()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(work.ctx, cancel)() // Stop ends this run with the others
	if e.Timeout > 0 {
		var done context.CancelFunc
		ctx, done = context.WithTimeout(ctx, e.Timeout)
		defer done()
	}
	c := cmd(ctx)
	c.WaitDelay = 2 * time.Second // a killed tool's output is not waited for
	err := c.Run()
	switch {
	case work.ctx.Err() != nil:
		return errStopped
	case err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded):
		return timedOut(e.Timeout)
	}
	return err
}

// timedOut is the error for a run of YARA-X that took longer than the time given.
type timedOut time.Duration

func (t timedOut) Error() string {
	return fmt.Sprintf("YARA-X did not finish within %s and was stopped (%s sets the time one run may take, 0 for no limit)", time.Duration(t), EnvTimeout)
}
