package validate

import (
	"context"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/stvemillertime/cerebro/internal/diag"
	"github.com/stvemillertime/cerebro/internal/ir"
)

// Report says what validation did.
type Report struct {
	Status   string    `json:"status"` // ok | failed | skipped
	Engine   string    `json:"engine,omitempty"`
	Reason   string    `json:"reason,omitempty"`
	Compiled bool      `json:"compiled"`
	SelfTest *SelfTest `json:"selfTest,omitempty"`
}

// SelfTest is the result of scanning one planted sample per pattern form. A sample holds
// the bytes its pattern was written from, so a hit says that the pattern as written, with
// its modifiers, is one YARA-X finds; it does not say that the mutation behind the bytes
// is the right one.
type SelfTest struct {
	Patterns int    `json:"patterns"` // how many patterns the samples were built for
	Samples  int    `json:"samples"`
	Passed   int    `json:"passed"`
	Failed   []Miss `json:"failed"`
}

// Miss is a planted sample its own pattern did not match.
type Miss struct {
	Rule      string `json:"rule"`
	Pattern   string `json:"pattern"`
	Form      string `json:"form"`
	SampleHex string `json:"sampleHex"`
}

// Target is one pattern to self-test.
type Target struct {
	Rule, ID string
	Pattern  ir.Pattern
	Samples  [][]byte // supplied by emitters
}

type form struct {
	label string
	bytes []byte
}

func widen(b []byte) []byte {
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, c, 0)
	}
	return out
}

func randBytes(r *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Intn(256))
	}
	return b
}

func b64(data []byte, alphabet string) []byte {
	if alphabet == "" {
		alphabet = ir.StdBase64
	}
	var out []byte
	for i := 0; i+3 <= len(data); i += 3 { // whole groups only; the tail is random padding anyway
		v := uint(data[i])<<16 | uint(data[i+1])<<8 | uint(data[i+2])
		out = append(out, alphabet[v>>18], alphabet[v>>12&63], alphabet[v>>6&63], alphabet[v&63])
	}
	return out
}

func instantiate(tokens []ir.HexToken, r *rand.Rand) []byte {
	var out []byte
	for _, t := range tokens {
		switch t.T {
		case ir.TByte:
			out = append(out, t.V)
		case ir.TMasked:
			out = append(out, t.V&t.Mask|byte(r.Intn(256))&^t.Mask)
		case ir.TJump:
			hi := t.Max
			if hi < 0 {
				hi = t.Min + 4
			}
			out = append(out, randBytes(r, t.Min+r.Intn(hi-t.Min+1))...)
		case ir.TAlt:
			out = append(out, instantiate(t.Options[r.Intn(len(t.Options))], r)...)
		}
	}
	return out
}

// forms builds the concrete byte strings a pattern must match, one per modifier case.
func forms(t Target, r *rand.Rand) []form {
	p := t.Pattern
	var out []form
	if p.Kind == ir.Hex {
		for i, s := range t.Samples {
			out = append(out, form{fmt.Sprintf("emitter sample %d", i), s})
		}
		for i := 0; i < 2; i++ {
			out = append(out, form{fmt.Sprintf("random instance %d", i), instantiate(p.Tokens, r)})
		}
		return out
	}
	v := append([]byte(nil), p.Value...)
	if p.Has(ir.Nocase) {
		for i, c := range v {
			if (c|0x20) >= 'a' && (c|0x20) <= 'z' && r.Intn(2) == 0 {
				v[i] = c ^ 0x20
			}
		}
	}
	var bases []form
	if !p.Has(ir.Wide) || p.Has(ir.Ascii) {
		bases = append(bases, form{"ascii", v})
	}
	if p.Has(ir.Wide) {
		bases = append(bases, form{"wide", widen(v)})
	}
	if x, ok := p.Mod(ir.Xor); ok {
		var next []form
		for _, b := range bases {
			if x.Max < x.Min {
				continue // a range with no key in it: nothing to plant
			}
			for _, k := range []int{x.Min, x.Max, x.Min + r.Intn(x.Max-x.Min+1)} {
				e := make([]byte, len(b.bytes))
				for i, c := range b.bytes {
					e[i] = c ^ byte(k)
				}
				if p.Has(ir.Fullword) {
					// YARA-X XORs the bytes around a match with the key before it checks them,
					// so the delimiters are encoded too: a NUL is the key byte.
					e = append(append([]byte{byte(k)}, e...), byte(k))
				}
				next = append(next, form{fmt.Sprintf("%s xor %#02x", b.label, k), e})
			}
		}
		bases = next
	}
	// base64 and base64wide together are alternatives: YARA-X looks for the text in either
	// encoding, never in one inside the other.
	var encoded []form
	for _, kind := range []string{ir.Base64, ir.Base64Wide} {
		m, ok := p.Mod(kind)
		if !ok {
			continue
		}
		for _, b := range bases {
			for a := 0; a < 3; a++ {
				data := append(append(randBytes(r, a), b.bytes...), randBytes(r, 3)...)
				e := b64(data, m.Alphabet)
				if kind == ir.Base64Wide {
					e = widen(e)
				}
				encoded = append(encoded, form{fmt.Sprintf("%s %s align %d", b.label, kind, a), e})
			}
		}
	}
	if encoded != nil {
		return encoded
	}
	return bases
}

// planted is one sample and the pattern that must match it.
type planted struct {
	t    Target
	form string
	data []byte
}

// plant builds one sample per pattern form. The bytes depend only on the rule and pattern
// names, so a run can be repeated.
func plant(targets []Target) []planted {
	var out []planted
	for _, t := range targets {
		h := fnv.New64a()
		h.Write([]byte(t.Rule + t.ID))
		r := rand.New(rand.NewSource(int64(h.Sum64())))
		for _, f := range forms(t, r) {
			pad := func(n int) []byte {
				if !t.Pattern.Has(ir.Fullword) {
					return randBytes(r, n)
				}
				return make([]byte, n) // NUL delimiters
			}
			var data []byte
			if r.Intn(2) == 0 {
				data = pad(3)
			}
			data = append(append(data, f.bytes...), pad(1+r.Intn(5))...)
			out = append(out, planted{t, f.label, data})
		}
	}
	return out
}

func sampleName(i int) string { return fmt.Sprintf("%07d.bin", i) }

// workers is how many goroutines write or remove the samples: a large rule set plants a
// hundred thousand of them, and one file at a time that is seconds of waiting on the kernel.
func workers(n int) int {
	return max(1, min(runtime.GOMAXPROCS(0), 8, n/256))
}

// each calls f(i) for i in [0, n) from several goroutines and returns the first error.
func each(n int, f func(i int) error) error {
	w := workers(n)
	errs := make([]error, w)
	var wg sync.WaitGroup
	for k := 0; k < w; k++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := k; i < n; i += w {
				if err := f(i); err != nil {
					errs[k] = err
					return
				}
			}
		}()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

func writeSamples(dir string, ps []planted) error {
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	return each(len(ps), func(i int) error {
		if stopping() {
			return errStopped
		}
		return os.WriteFile(filepath.Join(dir, sampleName(i)), ps[i].data, 0o600)
	})
}

// cleanup removes the working directory and the n samples in it.
func cleanup(dir string, n int) {
	// What cannot be removed here is left to the system's own clearing of its temporary
	// directory: the run has its result either way.
	_ = each(n, func(i int) error {
		_ = os.Remove(filepath.Join(dir, "samples", sampleName(i)))
		return nil
	})
	removeDir(dir)
}

// judge compares what the scan matched with what was planted.
func judge(ps []planted, hits map[string]map[string]bool) *SelfTest {
	st := &SelfTest{Samples: len(ps), Failed: []Miss{}}
	seen := map[string]bool{}
	for i, pl := range ps {
		if k := pl.t.Rule + "\x00" + pl.t.ID; !seen[k] {
			seen[k] = true
			st.Patterns++
		}
		if hits[sampleName(i)][pl.t.Rule+"\x00"+pl.t.ID] {
			st.Passed++
			continue
		}
		d := pl.data
		if len(d) > 96 {
			d = d[:96]
		}
		st.Failed = append(st.Failed, Miss{pl.t.Rule, pl.t.ID, pl.form, hex.EncodeToString(d)})
	}
	return st
}

// SelfTest writes one sample per pattern form and scans them all in one YARA-X run.
// rulesSrc must be the rule set with every condition replaced by `any of them` and with no
// pattern private: a scan does not report a private pattern, and its sample would count as
// missed.
func (e *Engine) SelfTest(rulesSrc string, targets []Target) (*SelfTest, error) {
	ps := plant(targets)
	if len(ps) == 0 {
		return judge(ps, nil), nil
	}
	dir, err := tempDir("cerebro-selftest-")
	if err != nil {
		return nil, err
	}
	defer cleanup(dir, len(ps))
	rulesPath := filepath.Join(dir, "rules.yar")
	if err := os.WriteFile(rulesPath, []byte(rulesSrc), 0o600); err != nil {
		return nil, err
	}
	return e.selfTest(context.Background(), rulesPath, filepath.Join(dir, "samples"), ps)
}

func (e *Engine) selfTest(ctx context.Context, rulesPath, samples string, ps []planted) (*SelfTest, error) {
	if err := writeSamples(samples, ps); err != nil {
		return nil, err
	}
	hits, _, err := e.scan(ctx, rulesPath, samples)
	if err != nil {
		return nil, err
	}
	return judge(ps, hits), nil
}

// Outcome is what compiling one rules file and scanning its planted samples gave.
type Outcome struct {
	Diagnostics []diag.Diagnostic // the compiler's errors and warnings
	Err         error             // the compiler could not be run
	SelfTest    *SelfTest         // nil when the rules did not compile
	SelfTestErr error             // the rules compiled and the scan could not be run
}

func failed(ds []diag.Diagnostic) bool {
	for _, d := range ds {
		if d.Severity == diag.Error {
			return true
		}
	}
	return false
}

// CheckAndSelfTest does what CheckSource(src) and then, if src compiled, SelfTest(anySrc,
// targets) do, in less time: compiling is most of the work of either, and here it is done
// once, or twice side by side.
//
// anySrc is src with every condition replaced by `any of them` and no pattern private.
// Pass "" when src is that already: the scan of the planted samples then runs on src
// itself and its compiler output is the check.
func (e *Engine) CheckAndSelfTest(src, anySrc string, targets []Target) Outcome {
	dir, err := tempDir("cerebro-")
	if err != nil {
		return Outcome{Err: err}
	}
	ps := plant(targets)
	defer cleanup(dir, len(ps))
	rules, samples := filepath.Join(dir, "rules.yar"), filepath.Join(dir, "samples")
	if err := os.WriteFile(rules, []byte(src), 0o600); err != nil {
		return Outcome{Err: err}
	}
	check := func() Outcome {
		ds, err := e.Check(rules)
		return Outcome{Diagnostics: ds, Err: err}
	}
	if len(ps) == 0 {
		o := check()
		if o.Err == nil && !failed(o.Diagnostics) {
			o.SelfTest = judge(ps, nil)
		}
		return o
	}
	if anySrc == "" {
		err := writeSamples(samples, ps)
		if err == nil {
			var hits map[string]map[string]bool
			var said string
			if hits, said, err = e.scan(context.Background(), rules, samples); err == nil {
				return Outcome{Diagnostics: parse(said), SelfTest: judge(ps, hits)}
			}
		}
		// The scan did not run. If that is because the rules do not compile, the check says so
		// in the form the caller expects; if not, the scan's own failure is the result.
		o := check()
		if o.Err == nil && !failed(o.Diagnostics) {
			o.SelfTestErr = err
		}
		return o
	}
	anyRules := filepath.Join(dir, "any.yar")
	var st *SelfTest
	var stErr error
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if stErr = os.WriteFile(anyRules, []byte(anySrc), 0o600); stErr == nil {
			st, stErr = e.selfTest(ctx, anyRules, samples, ps)
		}
	}()
	o := check()
	if o.Err != nil || failed(o.Diagnostics) {
		cancel() // the samples are not wanted: stop the scan
		<-done
		return o
	}
	<-done
	o.SelfTest, o.SelfTestErr = st, stErr
	return o
}
