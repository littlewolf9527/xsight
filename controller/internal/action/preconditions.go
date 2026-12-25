package action

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/littlewolf9527/xsight/controller/internal/store"
)

func checkAllPreconditions(structured []store.ActionPrecondition, act store.ResponseAction, attack *store.Attack, prefixStr string, getFA func() *FlowAnalysis) (bool, string) {
	if len(structured) > 0 {
		// Structured preconditions exist — they are the single source of truth
		for _, p := range structured {
			if !evaluateStructuredPrecondition(p, attack, prefixStr, getFA) {
				return false, fmt.Sprintf("%s %s %s failed", p.Attribute, p.Operator, p.Value)
			}
		}
		return true, "" // all structured conditions passed, ignore legacy JSONB
	}

	// No structured preconditions — fall back to legacy JSONB
	if evaluatePreconditions(act.Preconditions, attack, prefixStr) {
		return true, ""
	}
	return false, "legacy precondition failed"
}

// evaluateStructuredPrecondition checks one structured precondition row.
// getFA is a lazy loader — only called for flow-dependent attributes. If it returns nil, flow attributes fail closed.
func evaluateStructuredPrecondition(p store.ActionPrecondition, attack *store.Attack, prefixStr string, getFA func() *FlowAnalysis) bool {
	switch p.Attribute {
	case "cidr":
		// Extract prefix length from attack's DstIP (not owning prefix).
		// For subnet attacks: DstIP = "10.0.0.0/24" → 24
		// Bare hosts use /32 or /128; invalid IPs retain the legacy /32 fallback.
		prefixLen := int64(32)
		if idx := strings.IndexByte(attack.DstIP, '/'); idx >= 0 {
			if pl, err := strconv.ParseInt(attack.DstIP[idx+1:], 10, 64); err == nil {
				prefixLen = pl
			}
		} else if ip := net.ParseIP(attack.DstIP); ip != nil && ip.To4() == nil {
			prefixLen = 128
		}
		return compareIntOp(p.Operator, p.Value, prefixLen)
	case "decoder":
		return matchStringOp(p.Operator, p.Value, attack.DecoderFamily)
	case "attack_type":
		return matchStringOp(p.Operator, p.Value, attack.AttackType)
	case "severity":
		return matchStringOp(p.Operator, p.Value, attack.Severity)
	case "pps", "peak_pps":
		return compareIntOp(p.Operator, p.Value, attack.PeakPPS)
	case "bps", "peak_bps":
		return compareIntOp(p.Operator, p.Value, attack.PeakBPS)
	case "node":
		return matchStringInSlice(p.Operator, p.Value, attack.NodeSources)
	case "domain":
		return matchStringOp(p.Operator, p.Value, attackDomain(attack.DstIP))
	case "carpet_bomb":
		// v1.3 Phase 1c: semantic alias for subnet-scope attacks. Equivalent to
		// `domain eq subnet` but named after the attack pattern it targets, for
		// readability in Response configs ("precondition: carpet_bomb eq true").
		//
		// Value is "true" / "false". Operators: eq / neq.
		isCarpet := attackDomain(attack.DstIP) == "subnet"
		wantStr := strings.ToLower(strings.TrimSpace(p.Value))
		want := wantStr == "true" || wantStr == "1" || wantStr == "yes"
		switch p.Operator {
		case "eq":
			return isCarpet == want
		case "neq":
			return isCarpet != want
		default:
			log.Printf("action: carpet_bomb precondition only supports eq/neq, got %q", p.Operator)
			return false
		}
	case "dominant_src_port":
		fa := getFA()
		if fa == nil {
			log.Printf("action: precondition %q: no flow data available, blocking", p.Attribute)
			return false
		}
		return compareIntOp(p.Operator, p.Value, int64(fa.DominantSrcPort))
	case "dominant_src_port_pct":
		fa := getFA()
		if fa == nil {
			log.Printf("action: precondition %q: no flow data available, blocking", p.Attribute)
			return false
		}
		return compareIntOp(p.Operator, p.Value, int64(fa.DominantSrcPortPct))
	case "dominant_dst_port":
		fa := getFA()
		if fa == nil {
			log.Printf("action: precondition %q: no flow data available, blocking", p.Attribute)
			return false
		}
		return compareIntOp(p.Operator, p.Value, int64(fa.DominantDstPort))
	case "dominant_dst_port_pct":
		fa := getFA()
		if fa == nil {
			log.Printf("action: precondition %q: no flow data available, blocking", p.Attribute)
			return false
		}
		return compareIntOp(p.Operator, p.Value, int64(fa.DominantDstPortPct))
	case "unique_src_ips":
		fa := getFA()
		if fa == nil {
			log.Printf("action: precondition %q: no flow data available, blocking", p.Attribute)
			return false
		}
		return compareIntOp(p.Operator, p.Value, int64(fa.UniqueSrcIPs))
	default:
		log.Printf("action: unknown precondition attribute %q, blocking (fail closed)", p.Attribute)
		return false
	}
}

// attackDomain returns "internal_ip" for single-IP attacks (/32 IPv4, /128 IPv6, or bare IP)
// and "subnet" for CIDR attacks. Handles both in-memory format ("10.0.0.1") and
// DB-read format ("10.0.0.1/32") from postgres inet::TEXT.
func attackDomain(dstIP string) string {
	if idx := strings.IndexByte(dstIP, '/'); idx >= 0 {
		pl, err := strconv.ParseInt(dstIP[idx+1:], 10, 64)
		if err != nil {
			return "internal_ip"
		}
		host := dstIP[:idx]
		if strings.Contains(host, ":") {
			// IPv6: single IP = /128
			if pl != 128 {
				return "subnet"
			}
		} else {
			// IPv4: single IP = /32
			if pl != 32 {
				return "subnet"
			}
		}
	}
	return "internal_ip"
}

// matchStringOp handles eq/neq/in/not_in operators for string values.
func matchStringOp(op, expected, actual string) bool {
	switch op {
	case "eq":
		return actual == expected
	case "neq":
		return actual != expected
	case "in", "not_in":
		found := false
		for _, v := range strings.Split(expected, ",") {
			if strings.TrimSpace(v) == actual {
				found = true
				break
			}
		}
		if op == "in" {
			return found
		}
		return !found
	}
	return false
}

// matchStringInSlice checks if any element in the slice matches.
func matchStringInSlice(op, expected string, actual []string) bool {
	switch op {
	case "eq", "in":
		targets := strings.Split(expected, ",")
		for _, a := range actual {
			for _, t := range targets {
				if strings.TrimSpace(t) == a {
					return true
				}
			}
		}
		return false
	}
	return false
}

// compareIntOp handles gt/lt/gte/lte/eq/in operators for int64 values.
func compareIntOp(op, valStr string, actual int64) bool {
	if op == "in" || op == "not_in" {
		found := false
		for _, s := range strings.Split(valStr, ",") {
			v, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
			if err == nil && v == actual {
				found = true
				break
			}
		}
		if op == "in" {
			return found
		}
		return !found
	}
	val, err := strconv.ParseInt(strings.TrimSpace(valStr), 10, 64)
	if err != nil {
		return false
	}
	switch op {
	case "gt":
		return actual > val
	case "gte":
		return actual >= val
	case "lt":
		return actual < val
	case "lte":
		return actual <= val
	case "eq":
		return actual == val
	case "neq":
		return actual != val
	}
	return false
}

// evaluatePreconditions checks AND-logic preconditions against attack context (legacy JSONB).
func evaluatePreconditions(raw json.RawMessage, attack *store.Attack, prefixStr string) bool {
	if len(raw) == 0 || string(raw) == "null" {
		return true // no preconditions = always match
	}

	var conds map[string]string
	if err := json.Unmarshal(raw, &conds); err != nil {
		log.Printf("action: invalid precondition JSON, blocking action (fail closed): %v", err)
		return false // fail closed: invalid preconditions = block
	}

	for field, expr := range conds {
		if !checkCondition(field, expr, attack, prefixStr) {
			return false
		}
	}
	return true
}

func checkCondition(field, expr string, attack *store.Attack, prefixStr string) bool {
	switch field {
	case "peak_pps":
		return compareInt(expr, attack.PeakPPS)
	case "peak_bps":
		return compareInt(expr, attack.PeakBPS)
	case "severity":
		return attack.Severity == expr
	case "attack_type":
		return attack.AttackType == expr
	case "domain":
		return attackDomain(attack.DstIP) == expr
	case "prefix_len":
		return comparePrefixLen(expr, prefixStr)
	case "duration":
		if attack.StartedAt.IsZero() {
			return false
		}
		dur := int64(time.Since(attack.StartedAt).Seconds())
		return compareInt(expr, dur)
	default:
		log.Printf("action: unknown precondition field %q, blocking (fail closed)", field)
		return false // fail closed: unknown field = block
	}
}

func compareInt(expr string, actual int64) bool {
	expr = strings.TrimSpace(expr)
	if len(expr) < 2 {
		return false // fail closed
	}
	var op string
	var valStr string
	// Parse operator: >=, <=, >, <
	if len(expr) >= 2 && (expr[:2] == ">=" || expr[:2] == "<=") {
		op = expr[:2]
		valStr = expr[2:]
	} else {
		op = string(expr[0])
		valStr = expr[1:]
	}
	val, err := strconv.ParseInt(strings.TrimSpace(valStr), 10, 64)
	if err != nil {
		return false // fail closed
	}
	switch op {
	case ">":
		return actual > val
	case ">=":
		return actual >= val
	case "<":
		return actual < val
	case "<=":
		return actual <= val
	}
	return false // unknown operator = fail closed
}

func extractPrefixLen(dstIP string) string {
	if idx := strings.IndexByte(dstIP, '/'); idx >= 0 {
		return dstIP[idx+1:]
	}
	if ip := net.ParseIP(dstIP); ip != nil && ip.To4() == nil {
		return "128"
	}
	// Invalid IPs retain the legacy /32 fallback.
	return "32"
}

func comparePrefixLen(expr, dstIP string) bool {
	// Extract prefix length from CIDR notation (e.g. "10.2.0.0/24" → 24)
	// Bare hosts use /32 or /128; invalid IPs retain the legacy /32 fallback.
	prefixLen := int64(32)
	if idx := strings.IndexByte(dstIP, '/'); idx >= 0 {
		if pl, err := strconv.ParseInt(dstIP[idx+1:], 10, 64); err == nil {
			prefixLen = pl
		}
	} else if ip := net.ParseIP(dstIP); ip != nil && ip.To4() == nil {
		prefixLen = 128
	}
	return compareInt(expr, prefixLen)
}
