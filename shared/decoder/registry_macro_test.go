package decoder

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestDecoderRegistryBPFWrites(t *testing.T) {
	source, err := os.ReadFile("../../node/bpf/xsight.c")
	if err != nil {
		t.Fatal(err)
	}
	macro := regexp.MustCompile(`(?ms)^#define DECODER_SWITCH\([^\n]*\n.*?^\} while \(0\)`).FindString(string(source))
	if macro == "" {
		t.Fatal("node/bpf/xsight.c: missing DECODER_SWITCH")
	}
	macro = regexp.MustCompile(`(?s)/\*.*?\*/|//[^\n]*`).ReplaceAllString(macro, "")
	write := regexp.MustCompile(`__sync_fetch_and_add\s*\(\s*&\s*\((counts|byte_counts)\)\s*\[\s*(DECODER_\w+)\s*\]\s*,`)
	writes := make(map[string]int)
	for _, match := range write.FindAllStringSubmatch(macro, -1) {
		writes[match[1]+":"+match[2]]++
	}
	registered := 0
	for _, name := range Names {
		if name == "" {
			continue
		}
		registered++
		symbol := "DECODER_" + strings.ToUpper(name)
		if name == "fragment" {
			symbol = "DECODER_FRAG"
		}
		for _, counter := range []string{"counts", "byte_counts"} {
			if writes[counter+":"+symbol] == 0 {
				t.Errorf("decoder %q: add a (%s)[%s] write to DECODER_SWITCH in node/bpf/xsight.c", name, counter, symbol)
			}
		}
	}
	t.Logf("registered=%d distinct counter writes=%d", registered, len(writes))
}
