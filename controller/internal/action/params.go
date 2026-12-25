package action

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/littlewolf9527/xsight/controller/internal/store"
)

// SupportedTemplateVars enumerates every placeholder expandParams +
// flowAnalysisReplacements substitute. The API layer validates user-supplied
// payloads (xdrop_custom_payload and shell_extra_args) against
// this set so misspellings like {attack_dst_ip} fail loud at API time rather
// than silently leaking through expandParams as literals (and surfacing only
// later as a connector rejection / failed badge).
var SupportedTemplateVars = map[string]struct{}{
	"ip": {}, "dst_ip": {}, "prefix": {}, "prefix_len": {},
	"attack_type": {}, "decoder": {}, "severity": {},
	"peak_pps": {}, "peak_bps": {}, "event": {}, "attack_id": {},
	"started_at": {}, "duration": {}, "node_sources": {}, "reason_codes": {},
	"top_src_ips": {}, "top_src_ports": {}, "top_dst_ports": {},
	"dominant_src_port": {}, "dominant_src_port_pct": {},
	"dominant_dst_port": {}, "dominant_dst_port_pct": {},
	"src_ip": {}, "unique_src_ips": {}, "flow_summary_json": {},
}

// templateVarRegex extracts {name} placeholders. Only matches identifier-shaped
// names so JSON braces like `{"foo":"bar"}` (whose contents include `:` etc.)
// are not flagged.
var templateVarRegex = regexp.MustCompile(`\{([a-zA-Z_][a-zA-Z0-9_]*)\}`)

// ValidateTemplateVars returns an error if payload references any {var} not in
// SupportedTemplateVars. Empty payload is allowed (no-op). Placeholders
// preceded by `$` are treated as shell variable expansion (`${HOSTNAME}`) and
// skipped — they are a shell-layer construct, not an xSight template variable.
func ValidateTemplateVars(field, payload string) error {
	if payload == "" {
		return nil
	}
	for _, m := range templateVarRegex.FindAllStringSubmatchIndex(payload, -1) {
		start := m[0]
		if start > 0 && payload[start-1] == '$' {
			continue
		}
		name := payload[m[2]:m[3]]
		if _, ok := SupportedTemplateVars[name]; !ok {
			return fmt.Errorf("%s contains unknown template variable {%s}", field, name)
		}
	}
	return nil
}

// expandParams replaces {ip} {prefix} {attack_type} {top_src_ips} etc. in a template string.
func expandParams(template string, attack *store.Attack, eventType string, prefixStr string, fa *FlowAnalysis) string {
	duration := "0"
	if !attack.StartedAt.IsZero() {
		duration = strconv.FormatInt(int64(time.Since(attack.StartedAt).Seconds()), 10)
	}
	nodeSources := strings.Join(attack.NodeSources, ",")
	reasonCodes := strings.Join(attack.ReasonCodes, ",")

	pairs := []string{
		"{ip}", attack.DstIP,
		"{dst_ip}", attack.DstIP,
		"{prefix}", prefixStr,
		"{prefix_len}", extractPrefixLen(prefixStr),
		"{attack_type}", attack.AttackType,
		"{decoder}", attack.DecoderFamily,
		"{severity}", attack.Severity,
		"{peak_pps}", strconv.FormatInt(attack.PeakPPS, 10),
		"{peak_bps}", strconv.FormatInt(attack.PeakBPS, 10),
		"{event}", eventType,
		"{attack_id}", strconv.Itoa(attack.ID),
		"{started_at}", attack.StartedAt.Format(time.RFC3339),
		"{duration}", duration,
		"{node_sources}", nodeSources,
		"{reason_codes}", reasonCodes,
	}
	// Append flow analysis replacements (Phase 4)
	pairs = append(pairs, flowAnalysisReplacements(fa)...)

	return strings.NewReplacer(pairs...).Replace(template)
}
