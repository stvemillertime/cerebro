package pipeline

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/transform"
)

// parityDiffers lists the answers of the TypeScript implementation that this one does not
// give, each with the reason. Anything else that differs is a failure.
var parityDiffers = map[string]string{}

// parityNotPorted lists the transforms of the TypeScript implementation that this one
// does not have. They change the case of letters and nothing else, which the nocase
// modifier covers in one pattern.
var parityNotPorted = map[string]bool{"lower": true, "upper": true, "title": true, "alternate": true}

// testdata/parity/transforms.json is the catalogue of the TypeScript implementation this
// one was ported from, with the known answers it carried: a second implementation's word
// for what each of the first mutations does to a string. Every one of them must be the
// first output of the same step here, and every transform it lists must still exist.
func TestParityTransformExamples(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/parity/transforms.json")
	if err != nil {
		t.Fatal(err)
	}
	var catalogue []struct {
		ID       string
		Kind     string
		Examples []struct {
			Input     string
			Output    *string
			OutputHex string
			Params    map[string]any
		}
	}
	if err := json.Unmarshal(raw, &catalogue); err != nil {
		t.Fatal(err)
	}
	checked, used := 0, map[string]bool{}
	for _, c := range catalogue {
		_, here := transform.Get(c.ID)
		switch {
		case here && parityNotPorted[c.ID]:
			t.Errorf("%s: listed as not ported, and it is here", c.ID)
		case !here && !parityNotPorted[c.ID]:
			t.Errorf("%s: the TypeScript implementation had it, and it is gone", c.ID)
		}
		if !here {
			continue
		}
		for _, ex := range c.Examples {
			var params []string
			for k, v := range ex.Params {
				params = append(params, fmt.Sprintf("%s=%v", k, v))
			}
			// The TypeScript implementation rearranged a string in chunks as if it were all
			// of the data, which is mode=whole here; the default is a pattern for each
			// place the string can start in a chunk (see TestChunkSwapsAtAnyOffset).
			if c.ID == "flipflop" || c.ID == "swap4" || c.ID == "swap8" || (c.ID == "percentu" && ex.Params["unit"] == "pair") {
				params = append(params, "mode=whole")
			}
			sort.Strings(params)
			step := c.ID
			if len(params) > 0 {
				step += "(" + strings.Join(params, ",") + ")"
			}
			// A TypeScript string is UTF-16 code units, and the port took each as one byte.
			var in []byte
			for _, r := range ex.Input {
				if r > 0xff {
					t.Fatalf("%s: input %q is not bytes", step, ex.Input)
				}
				in = append(in, byte(r))
			}
			want := ex.OutputHex
			if ex.Output != nil {
				want = hex.EncodeToString([]byte(*ex.Output))
			}
			key := fmt.Sprintf("%s on %q", step, ex.Input)
			got := "no output"
			if pl, err := Resolve(step); err != nil {
				got = err.Error()
			} else if outs, ds := pl.Run(in); len(outs) > 0 && len(ds) == 0 {
				got = hex.EncodeToString(outs[0].Pattern.Value)
			} else if len(ds) > 0 {
				got = ds[0].Message
			}
			checked++
			if why, known := parityDiffers[key]; known {
				used[key] = true
				if got == want {
					t.Errorf("%s: listed as differing (%s), and it does not", key, why)
				}
				continue
			}
			if got != want {
				w, _ := hex.DecodeString(want)
				g, _ := hex.DecodeString(got)
				t.Errorf("%s = %q (%s), TypeScript gave %q", key, g, got, w)
			}
		}
	}
	if checked < 57 {
		t.Errorf("only %d known answers were checked", checked)
	}
	for key := range parityDiffers {
		if !used[key] {
			t.Errorf("parityDiffers lists %s, which the catalogue does not hold", key)
		}
	}
}
