package flow

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/littlewolf9527/xsight/shared/decoder"
)

func TestProtocolToDecodersBPF(t *testing.T) {
	header, err := os.ReadFile("../../bpf/xsight.h")
	if err != nil {
		t.Fatal(err)
	}
	// These protocol numbers normally come from the generated vmlinux.h.
	defs := map[string]int{"IPPROTO_TCP": 6, "IPPROTO_UDP": 17, "IPPROTO_ICMP": 1}
	comments := regexp.MustCompile(`(?s)/\*.*?\*/|//[^\n]*`)
	define := regexp.MustCompile(`(?m)^[ \t]*#[ \t]*define[ \t]+((?:IPPROTO|DECODER)_\w+)\b(.*)$`)
	decimal := regexp.MustCompile(`^(?:0|[1-9][0-9]*)$`)
	for _, m := range define.FindAllStringSubmatch(comments.ReplaceAllString(string(header), " "), -1) {
		rhs := strings.TrimSpace(m[2])
		if !decimal.MatchString(rhs) {
			t.Fatalf("xsight.h: unsupported definition %s %q, want a decimal integer", m[1], rhs)
		}
		value, err := strconv.Atoi(rhs)
		if err != nil {
			t.Fatal(err)
		}
		defs[m[1]] = value
	}

	source, err := os.ReadFile("../../bpf/xsight.c")
	if err != nil {
		t.Fatal(err)
	}
	macro := regexp.MustCompile(`(?ms)^#define DECODER_SWITCH\([^\n]*\n.*?^\} while \(0\)`).FindString(string(source))
	if macro == "" {
		t.Fatal("node/bpf/xsight.c: missing DECODER_SWITCH")
	}
	macro = strings.ReplaceAll(macro, "\\\n", "\n")
	macro = comments.ReplaceAllString(macro, " ")
	label := regexp.MustCompile(`\bcase\b\s*([^:;{}]*?)\s*:`)
	branch := regexp.MustCompile(`(?s)((?:` + label.String() + `\s*)+|\bdefault:)(.*?)\bbreak\s*;`)
	caseCount := len(regexp.MustCompile(`\bcase\b`).FindAllStringIndex(macro, -1))
	conditional := regexp.MustCompile(`\bif\s*\(`)
	write := regexp.MustCompile(`\(counts\)\s*\[\s*(DECODER_\w+)\s*\]`)
	protocols := make(map[int]int)
	fallback := -1
	for _, b := range branch.FindAllStringSubmatch(macro, -1) {
		// The first conditional starts the additive TCP flag checks.
		main := conditional.Split(b[3], 2)[0]
		hits := write.FindAllStringSubmatch(main, -1)
		if len(hits) != 1 {
			t.Fatalf("DECODER_SWITCH %s: expected one unconditional packet counter, got %d", b[1], len(hits))
		}
		index, ok := defs[hits[0][1]]
		if !ok || index < 0 || index >= len(decoder.Names) || decoder.Names[index] == "" {
			t.Fatalf("unregistered BPF decoder %s", hits[0][1])
		}
		if b[1] == "default:" {
			if fallback != -1 {
				t.Fatal("duplicate DECODER_SWITCH default")
			}
			fallback = index
			continue
		}
		for _, m := range label.FindAllStringSubmatch(b[1], -1) {
			proto, ok := defs[m[1]]
			if !strings.HasPrefix(m[1], "IPPROTO_") || !ok || proto < 0 || proto > 255 {
				t.Fatalf("DECODER_SWITCH: unsupported case %q, want a defined IPPROTO_ name in range 0..255", m[1])
			}
			if _, exists := protocols[proto]; exists {
				t.Fatalf("duplicate protocol case %d", proto)
			}
			protocols[proto] = index
		}
	}
	if len(protocols) != caseCount {
		t.Fatalf("DECODER_SWITCH: parsed %d of %d case labels, check for unsupported labels or missing breaks", len(protocols), caseCount)
	}
	if fallback < 0 || len(protocols) == 0 {
		t.Fatal("DECODER_SWITCH must have protocol cases and a default")
	}
	for protocol := 0; protocol <= 255; protocol++ {
		want, ok := protocols[protocol]
		if !ok {
			want = fallback
		}
		got, n := ProtocolToDecoders(uint8(protocol), 0)
		if n != 1 || got[0] != want {
			t.Errorf("protocol=%d: ProtocolToDecoders hits=%d first=%d, node/bpf/xsight.c DECODER_SWITCH wants %s (%d)", protocol, n, got[0], decoder.Names[want], want)
		}
	}
	t.Logf("protocols=256 explicit=%d default=%s TCP flags=0", len(protocols), decoder.Names[fallback])
}
