package validate

import (
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"math/rand"
	"os"
	"path/filepath"

	"github.com/stvemillertime/Cerebro-NG/internal/ir"
)

// Report says what validation did.
type Report struct {
	Status   string    `json:"status"` // ok | failed | skipped
	Engine   string    `json:"engine,omitempty"`
	Reason   string    `json:"reason,omitempty"`
	Compiled bool      `json:"compiled"`
	SelfTest *SelfTest `json:"selfTest,omitempty"`
}

// SelfTest is the result of scanning one planted sample per pattern form.
type SelfTest struct {
	Samples int    `json:"samples"`
	Passed  int    `json:"passed"`
	Failed  []Miss `json:"failed"`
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
			for _, k := range []int{x.Min, x.Max, x.Min + r.Intn(x.Max-x.Min+1)} {
				e := make([]byte, len(b.bytes))
				for i, c := range b.bytes {
					e[i] = c ^ byte(k)
				}
				next = append(next, form{fmt.Sprintf("%s xor %#02x", b.label, k), e})
			}
		}
		bases = next
	}
	for _, kind := range []string{ir.Base64, ir.Base64Wide} {
		m, ok := p.Mod(kind)
		if !ok {
			continue
		}
		var next []form
		for _, b := range bases {
			for a := 0; a < 3; a++ {
				data := append(append(randBytes(r, a), b.bytes...), randBytes(r, 3)...)
				e := b64(data, m.Alphabet)
				if kind == ir.Base64Wide {
					e = widen(e)
				}
				next = append(next, form{fmt.Sprintf("%s %s align %d", b.label, kind, a), e})
			}
		}
		bases = next
	}
	return bases
}

// SelfTest writes one sample per pattern form and scans them all in one YARA-X run.
// rulesSrc must be the rule set with every condition replaced by `any of them`.
func (e *Engine) SelfTest(rulesSrc string, targets []Target) (*SelfTest, error) {
	dir, err := os.MkdirTemp("", "cerebro-selftest-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	rulesPath := filepath.Join(dir, "rules.yar")
	if err := os.WriteFile(rulesPath, []byte(rulesSrc), 0o600); err != nil {
		return nil, err
	}
	samples := filepath.Join(dir, "samples")
	if err := os.Mkdir(samples, 0o700); err != nil {
		return nil, err
	}
	type planted struct {
		t    Target
		form string
		data []byte
	}
	plantedBy := map[string]planted{}
	n := 0
	for _, t := range targets {
		if t.Pattern.Has(ir.Private) {
			continue // private patterns are never reported, so they can't be checked this way
		}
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
			name := fmt.Sprintf("%07d.bin", n)
			n++
			if err := os.WriteFile(filepath.Join(samples, name), data, 0o600); err != nil {
				return nil, err
			}
			plantedBy[name] = planted{t, f.label, data}
		}
	}
	st := &SelfTest{Samples: n, Failed: []Miss{}}
	if n == 0 {
		return st, nil
	}
	hits, err := e.scan(rulesPath, samples)
	if err != nil {
		return nil, err
	}
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("%07d.bin", i)
		pl := plantedBy[name]
		if hits[name][pl.t.Rule+"\x00"+pl.t.ID] {
			st.Passed++
			continue
		}
		d := pl.data
		if len(d) > 96 {
			d = d[:96]
		}
		st.Failed = append(st.Failed, Miss{pl.t.Rule, pl.t.ID, pl.form, hex.EncodeToString(d)})
	}
	return st, nil
}
