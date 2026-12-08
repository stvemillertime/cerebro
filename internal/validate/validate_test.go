package validate

import (
	"os"
	"reflect"
	"runtime"
	"testing"

	"github.com/stvemillertime/cerebro/internal/ir"
)

func engine(t *testing.T) *Engine {
	t.Helper()
	e, err := Find("")
	if err != nil {
		if os.Getenv("CEREBRO_REQUIRE_YARA_X") != "" {
			t.Fatal("YARA-X command-line tool (yr) not installed, and CEREBRO_REQUIRE_YARA_X is set")
		}
		t.Skip("YARA-X command-line tool (yr) not installed")
	}
	return e
}

// CheckAndSelfTest must give what CheckSource and then SelfTest give, whether it compiles
// the rules once (the conditions are `any of them` already) or twice side by side.
func TestCheckAndSelfTestAgreesWithTheTwoSteps(t *testing.T) {
	e := engine(t)
	text := func(v string) ir.Pattern { return ir.Pattern{Kind: ir.Text, Value: []byte(v)} }
	rule := func(cond string) string {
		return "rule r {\n  strings:\n    $a = \"kernel32.dll\"\n    $b = \"A\" // one byte: the compiler warns that it is slow\n  condition:\n    " + cond + "\n}\n"
	}
	targets := []Target{{Rule: "r", ID: "$a", Pattern: text("kernel32.dll")}, {Rule: "r", ID: "$b", Pattern: text("A")}}
	missing := []Target{{Rule: "r", ID: "$a", Pattern: text("user32.dll")}, {Rule: "r", ID: "$b", Pattern: text("A")}} // $a cannot match its sample
	broken := "rule r {\n  strings:\n    $a = \"kernel32.dll\"\n  condition:\n    $a and\n}\n"
	cases := []struct {
		name, src, anySrc string
		targets           []Target
	}{
		{"one compilation", rule("any of them"), "", targets},
		{"two compilations", rule("all of them"), rule("any of them"), targets},
		{"one compilation, a miss", rule("any of them"), "", missing},
		{"two compilations, a miss", rule("all of them"), rule("any of them"), missing},
		{"one compilation, no samples", rule("any of them"), "", nil},
		{"one compilation, does not compile", broken, "", targets},
		{"two compilations, does not compile", broken, rule("any of them"), targets},
	}
	for _, c := range cases {
		ds, err := e.CheckSource(c.src)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		var st *SelfTest
		if !failed(ds) {
			anySrc := c.anySrc
			if anySrc == "" {
				anySrc = c.src
			}
			if st, err = e.SelfTest(anySrc, c.targets); err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
		}
		o := e.CheckAndSelfTest(c.src, c.anySrc, c.targets)
		if o.Err != nil || o.SelfTestErr != nil {
			t.Errorf("%s: %v, %v", c.name, o.Err, o.SelfTestErr)
		}
		if !reflect.DeepEqual(o.Diagnostics, ds) {
			t.Errorf("%s: diagnostics\n got %+v\nwant %+v", c.name, o.Diagnostics, ds)
		}
		if !reflect.DeepEqual(o.SelfTest, st) {
			t.Errorf("%s: self-test\n got %+v\nwant %+v", c.name, o.SelfTest, st)
		}
	}
	// What the cases above are meant to exercise.
	if ds, _ := e.CheckSource(rule("any of them")); len(ds) == 0 || failed(ds) {
		t.Errorf("the rule should compile with a warning, got %+v", ds)
	}
	if st, _ := e.SelfTest(rule("any of them"), missing); st == nil || len(st.Failed) != 1 || st.Samples != 2 {
		t.Errorf("one of two samples should be missed, got %+v", st)
	}
	if ds, _ := e.CheckSource(broken); !failed(ds) {
		t.Errorf("the broken rule should not compile, got %+v", ds)
	}
}

// A tool is asked for its version once, and again when the file at its path changes.
func TestFindAsksOnce(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in tool is a shell script")
	}
	dir := t.TempDir()
	tool, count := dir+"/yr", dir+"/count"
	write := func(version string) {
		t.Helper()
		if err := os.WriteFile(tool, []byte("#!/bin/sh\necho x >> '"+count+"'\necho yara-x-cli "+version+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	asked := func() int {
		b, _ := os.ReadFile(count)
		return len(b) / 2
	}
	write("1.2.3")
	for i := 0; i < 3; i++ {
		if e, err := Find(tool); err != nil || e.Version != "YARA-X 1.2.3" {
			t.Fatalf("Find: %+v, %v", e, err)
		}
	}
	if asked() != 1 {
		t.Errorf("asked %d times, want 1", asked())
	}
	write("1.2.30") // another size
	if e, err := Find(tool); err != nil || e.Version != "YARA-X 1.2.30" || asked() != 2 {
		t.Errorf("after the tool changed: %+v, %v, asked %d times", e, err, asked())
	}
}
