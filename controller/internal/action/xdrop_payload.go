package action

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/littlewolf9527/xsight/controller/internal/store"
	"github.com/littlewolf9527/xsight/shared/decoder"
)

type xdropRequestItem struct {
	body  []byte
	hints []string
}

func (x *xdropExecution) buildRequests(ctx context.Context, attack *store.Attack, eventType, prefixStr string, fa *FlowAnalysis) (*store.ActionExecutionLog, error) {
	action := x.action
	xdropAction := action.XDropAction
	var err error
	var body []byte
	var shapeHints, itemHints []string
	var bodies [][]byte
	if len(action.XDropCustomPayload) > 0 && string(action.XDropCustomPayload) != "null" {
		// Preserve narrowing permissions before expanding the template. Invalid
		// template JSON keeps the legacy behavior with no narrowing permissions.
		var tpl map[string]any
		if json.Unmarshal(action.XDropCustomPayload, &tpl) != nil {
			tpl = nil
		}
		// Use custom payload with {var} expansion
		expanded := expandParams(string(action.XDropCustomPayload), attack, eventType, prefixStr, fa)
		// Fix JSON types: port and rate_limit fields must be integers, not strings.
		// expandParams does string replacement, so "src_port": "{dominant_src_port}" becomes "src_port": "53".
		// We parse and re-marshal to fix types.
		body, err = fixPayloadTypes([]byte(expanded))
		if err != nil {
			body = []byte(expanded) // fallback to raw string if fixup fails
		}
		// Normalize protocol field: xSight decoder_family values like "ip"
		// and "fragment" are not in xDrop's protocol enum; translate them
		// (e.g. "ip" → "all") so custom payloads with `{decoder}` work
		// across all threshold rule types without operator translation.
		body = normalizeXDropProtocol(body)
		// Auto-inject tcp_flags for TCP-flag-family attacks if not already
		// specified. Runs AFTER normalize so its protocol rewrite still
		// wins when protocol=<tcp_flag_decoder> expanded from {decoder}.
		body = injectTcpFlags(body, attack)
		// Auto-fill decoder / protocol for anomaly + gre/esp/igmp attacks
		// when operator's custom payload omitted them (parallel to
		// specializeXDropDecoder on the default-payload path). Runs last
		// so it sees the post-normalize + post-inject shape.
		body = specializeXDropDecoderBody(body, attack)
		// Final enforcement: strip fields illegal for this decoder's
		// DispatchClass (e.g. src_port/dst_port on GRE attacks). Runs
		// last so it catches any stray fields from expandParams or
		// fixPayloadTypes that the earlier steps did not remove.
		body = sanitizeXDropPayloadForDecoder(body, attack.DecoderFamily)
		var shaped map[string]any
		if json.Unmarshal(body, &shaped) == nil && shaped != nil {
			var shapedBodies []map[string]any
			shapedBodies, shapeHints, itemHints = shapeXDropBodies(tpl, shaped, fa, attack, attack.DecoderFamily, xdropAction == "rate_limit", func(id int) (*store.Threshold, error) {
				return x.store.Thresholds().Get(ctx, id)
			})
			for _, shapedBody := range shapedBodies {
				itemBody, err := json.Marshal(shapedBody)
				if err != nil {
					return nil, fmt.Errorf("marshal shaped xdrop payload: %w", err)
				}
				bodies = append(bodies, itemBody)
			}
		}
	} else {
		// Default payload: dst_ip drop/rate_limit based on xdrop_action.
		// v1.3 Phase 1c.1: subnet-scope attacks (carpet bombing) use dst_cidr
		// instead of dst_ip so xDrop matches on the whole subnet.
		actionStr := "drop"
		if xdropAction == "rate_limit" {
			actionStr = "rate_limit"
		}
		dstIP, dstCIDR := splitIPOrCIDR(attack.DstIP)
		payload := xdropRuleRequest{
			DstIP:   dstIP,
			DstCIDR: dstCIDR,
			Action:  actionStr,
			Comment: fmt.Sprintf("attack #%d %s", attack.ID, attack.AttackType),
		}
		specializeXDropDecoder(&payload, attack.DecoderFamily)
		body, err = json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("marshal xdrop payload: %w", err)
		}
		// Defense-in-depth: the typed struct never sets ports for non-L4
		// decoders, but run the sanitizer anyway so the invariant holds
		// regardless of future struct changes.
		body = sanitizeXDropPayloadForDecoder(body, attack.DecoderFamily)
	}

	if len(bodies) == 0 {
		bodies = [][]byte{body}
	}

	return x.checkRequests(attack, bodies, shapeHints, itemHints)
}

func (x *xdropExecution) checkRequests(attack *store.Attack, bodies [][]byte, shapeHints, itemHints []string) (*store.ActionExecutionLog, error) {
	for i, raw := range bodies {
		body, finalizeHints := finalizeXDropV3Body(raw, attack, xdropClaimRef(x.attackDBID, x.action.ID))
		hints := append([]string(nil), shapeHints...)
		if len(itemHints) > 0 {
			hints = append(hints, itemHints[i])
		}
		hints = append(hints, finalizeHints...)
		// Invalid stored rate limits must still yield a visible failure log.
		var check map[string]any
		if json.Unmarshal(body, &check) == nil {
			if x.action.XDropAction == "rate_limit" || check["action"] == "rate_limit" {
				rl, _ := check["rate_limit"].(float64)
				if rl <= 0 || rl > 4294967295 {
					errMsg := "xdrop rate_limit action has no valid rate_limit value in payload"
					message := strings.Join(append([]string{errMsg}, hints...), "; ")
					requestBody := truncateStr(string(body), 1024)
					failLog := newExecutionLog(x.attackDBID, x.action.ID, x.responseName, "xdrop", x.triggerPhase, "failed")
					failLog.ErrorMessage = message
					failLog.RequestBody = requestBody
					if len(bodies) == 1 {
						return failLog, fmt.Errorf("%s", errMsg)
					}
					x.rejected = append(x.rejected, failLog)
					continue
				}
			}
		}

		x.items = append(x.items, xdropRequestItem{body: body, hints: hints})
	}
	return nil, nil
}

// xDropCompatibleDecoders keeps the existing dispatch eligibility table.
// ADR-0004 #8: ip/ip_other have no faithful protocol mapping and remain
// excluded. IPv4 fragments use an explicit fragment condition; IPv6 keeps
// protocol=all. New protocol and sample-filter mappings live in xdropDecoderSpec.
var xDropCompatibleDecoders = map[string]bool{
	// L4 standard
	"tcp":      true,
	"tcp_syn":  true,
	"udp":      true,
	"icmp":     true,
	"fragment": true,
	// TCP flag family (v1.3) — protocol=tcp + tcp_flags specialization
	"tcp_ack": true,
	"tcp_rst": true,
	"tcp_fin": true,
	// Other IP protocols (v1.3) — xdrop proto-agnostic lookup matches on
	// IANA number; tcp_flags / ports degrade to wildcards.
	"gre":  true,
	"esp":  true,
	"igmp": true,
	// Anomaly families use v3 match_anomaly; drop and rate_limit are allowed.
	"bad_fragment": true,
	"invalid":      true,
	// "ip" / "ip_other" intentionally excluded — see doc comment above.
}

// IsXDropCompatibleDecoder reports whether an attack with the given
// decoder_family is eligible for xDrop rule creation. Exposed so the
// action engine dispatch path can gate xDrop actions without reaching
// into xdrop.go internals.
func IsXDropCompatibleDecoder(decoder string) bool {
	return xDropCompatibleDecoders[decoder]
}

// isAnomalyDecoder identifies families matched by v3 anomaly bits.
// IPv6 bad_fragment is rejected by v3, not by a local dispatch gate.
func isAnomalyDecoder(decoder string) bool {
	return decoder == "bad_fragment" || decoder == "invalid"
}

// tcpFlagDecoderMap maps TCP-flag family decoders to their canonical
// tcp_flags pattern. Patterns chosen to minimize false positives:
//
//	tcp_syn → "SYN,!ACK": pure SYN (handshake opener), excludes SYN+ACK
//	tcp_ack → "ACK,!SYN": ACK-flood / established traffic, excludes handshake
//	tcp_rst → "RST":       connection reset flood
//	tcp_fin → "FIN":       half-open close flood
//
// Used by both the default payload builder and injectTcpFlags (custom
// payload path).
var tcpFlagDecoderMap = map[string]string{
	"tcp_syn": "SYN,!ACK",
	"tcp_ack": "ACK,!SYN",
	"tcp_rst": "RST",
	"tcp_fin": "FIN",
}

// specializeXDropDecoder pins protocol to the attack per ADR-0004.
func specializeXDropDecoder(payload *xdropRuleRequest, decoder string) {
	payload.Protocol, _ = expectedXDropProtocol(decoder, xdropAddressFamily(payload.DstIP+payload.DstCIDR))
	payload.MatchAnomaly = xdropAnomalyBit(decoder)
	if flags := tcpFlagDecoderMap[decoder]; flags != "" {
		payload.TcpFlags = &flags
	}
}

// specializeXDropDecoderBody fills anomaly bits and missing IP protocols.
// finalizeXDropV3Body subsequently pins protocol to the attack.
func specializeXDropDecoderBody(body []byte, attack *store.Attack) []byte {
	decoderName := attack.DecoderFamily
	dc := decoder.GetDispatchClass(decoderName)
	isAnomaly := dc == decoder.Anomaly
	isIPProto := dc == decoder.PortlessProto && decoderName != "icmp" && decoderName != "fragment"
	if !isAnomaly && !isIPProto {
		return body
	}
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return body
	}
	if isAnomaly {
		if _, has := m["match_anomaly"]; !has {
			name, _ := m["decoder"].(string)
			if name == "" {
				name = decoderName
			}
			m["match_anomaly"] = xdropAnomalyBit(name)
		}
		if proto, _ := m["protocol"].(string); isAnomalyDecoder(proto) {
			delete(m, "protocol")
		}
	}
	if isIPProto {
		if _, has := m["protocol"]; !has {
			m["protocol"] = decoderName
		}
	}
	out, err := json.Marshal(m)
	if err != nil {
		return body
	}
	return out
}

// sanitizeXDropPayloadForDecoder is the dispatch-boundary enforcement point:
// it strips fields from the final xDrop HTTP body that are illegal for the
// attack's decoder DispatchClass. Called as the LAST step in the custom-payload
// pipeline (after specializeXDropDecoderBody) and after the default-payload
// marshal, so it sees the final shape before POST.
//
// DispatchClass rules:
//
//	Ported       → no-op (src_port/dst_port/tcp_flags all legal)
//	PortlessProto → delete src_port, dst_port, tcp_flags
//	Anomaly      → delete protocol, src_port, dst_port, tcp_flags
//	Unsupported  → no-op (engine.go gate prevents reaching here)
//
// See fix-plan-xdrop-port-bgp-schedule-2026-05-02.md §Bug 1.
func sanitizeXDropPayloadForDecoder(body []byte, decoderFamily string) []byte {
	dc := decoder.GetDispatchClass(decoderFamily)
	if dc == decoder.Ported || dc == decoder.Unsupported {
		return body
	}
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return body
	}
	switch dc {
	case decoder.PortlessProto:
		delete(m, "src_port")
		delete(m, "dst_port")
		delete(m, "tcp_flags")
	case decoder.Anomaly:
		delete(m, "protocol")
		delete(m, "src_port")
		delete(m, "dst_port")
		delete(m, "tcp_flags")
	}
	out, err := json.Marshal(m)
	if err != nil {
		return body
	}
	return out
}

// xdropRuleRequest is the default request body sent to xDrop API.
// Empty optional fields are omitted; finalize adds the v3 claim identity.
type xdropRuleRequest struct {
	DstIP        string  `json:"dst_ip,omitempty"`
	DstCIDR      string  `json:"dst_cidr,omitempty"` // v1.3: subnet-scope rule (carpet bombing)
	SrcIP        string  `json:"src_ip,omitempty"`
	SrcCIDR      string  `json:"src_cidr,omitempty"`
	DstPort      int     `json:"dst_port,omitempty"`
	SrcPort      int     `json:"src_port,omitempty"`
	Protocol     string  `json:"protocol,omitempty"`
	TcpFlags     *string `json:"tcp_flags,omitempty"` // e.g. "SYN,!ACK"; requires protocol=tcp
	MatchAnomaly int     `json:"match_anomaly,omitempty"`
	Fragment     string  `json:"fragment,omitempty"`
	Action       string  `json:"action"`               // "drop" or "rate_limit"
	RateLimit    int     `json:"rate_limit,omitempty"` // PPS, required if action=rate_limit
	Comment      string  `json:"comment,omitempty"`
}

// splitIPOrCIDR separates "10.0.0.1" vs "10.0.0.0/24".
// Returns (ip, cidr) where exactly one is populated: ip for /32|/128|bare,
// cidr for anything shorter. Used to route subnet-scope attacks (carpet bombing)
// to xDrop's dst_cidr match field instead of exact dst_ip.
func splitIPOrCIDR(s string) (ip, cidr string) {
	idx := strings.IndexByte(s, '/')
	if idx < 0 {
		return s, ""
	}
	host := s[:idx]
	plStr := s[idx+1:]
	// IPv4 /32 and IPv6 /128 are effectively exact IPs; route to dst_ip.
	if strings.Contains(host, ":") {
		if plStr == "128" {
			return host, ""
		}
	} else {
		if plStr == "32" {
			return host, ""
		}
	}
	return "", s
}

// fixPayloadTypes converts string values to proper JSON types for xDrop RuleRequest.
// After expandParams, numeric fields like src_port/dst_port/rate_limit are strings ("53").
// xDrop expects them as integers. This function parses the JSON, converts known numeric
// fields from string to int, and removes fields with empty string values (wildcard).
func fixPayloadTypes(raw []byte) ([]byte, error) {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}

	intFields := []string{"src_port", "dst_port", "rate_limit"}
	for _, f := range intFields {
		v, ok := m[f]
		if !ok {
			continue
		}
		switch val := v.(type) {
		case string:
			if val == "" || val == "0" {
				delete(m, f) // empty/zero = wildcard, remove from payload
			} else {
				n, err := strconv.Atoi(val)
				if err != nil {
					delete(m, f) // unparseable, remove
				} else {
					m[f] = n
				}
			}
		}
	}

	return json.Marshal(m)
}

// decoderToXDropProtocol maps xSight decoder_family values to xDrop's
// protocol field.
//
//	xSight decoder_family (protocol path):
//	  tcp / tcp_syn / tcp_ack / tcp_rst / tcp_fin → "tcp"
//	  udp                                         → "udp"
//	  icmp                                        → "icmp"
//	  gre / esp / igmp                            → "gre" / "esp" / "igmp"
//	  ip / fragment                               → "all"
//	  "" / unknown                                → ""  (caller leaves field alone)
//
// Anomaly decoders (bad_fragment/invalid) do NOT appear here — they
// dispatch through xdrop's `decoder` field (see isAnomalyDecoder +
// default-payload builder); trying to set protocol would either collapse
// to "all" (ambiguous) or duplicate the anomaly bit that Controller
// derives from `decoder`.
//
// TCP-flag-family decoders collapse to "tcp"; the flag specialization
// is injected separately by injectTcpFlags / the default payload builder.
func decoderToXDropProtocol(decoder string) string {
	switch decoder {
	case "tcp", "tcp_syn", "tcp_ack", "tcp_rst", "tcp_fin":
		return "tcp"
	case "udp":
		return "udp"
	case "icmp":
		return "icmp"
	case "gre":
		return "gre"
	case "esp":
		return "esp"
	case "igmp":
		return "igmp"
	case "ip", "fragment":
		return "all"
	default:
		return ""
	}
}

// normalizeXDropProtocol rewrites the `protocol` field in a custom xDrop
// payload to a value the xDrop API accepts. Runs unconditionally for every
// custom-payload xDrop request (after expandParams + fixPayloadTypes, before
// injectTcpFlags).
//
// Why this exists: operators configure payloads like
// `"protocol": "{decoder}"` for convenience. `{decoder}` expands to xSight's
// decoder_family name, which xDrop rejects as-is because its protocol enum
// is narrower. Without this normalization the rule create fails with HTTP
// 400 and the attack's xdrop_active_rules row goes to the failed state.
//
// Rewrite rules:
//   - protocol already a valid xDrop value (all/tcp/udp/icmp/icmpv6/gre/
//     esp/igmp) → no change
//   - protocol is an anomaly decoder (bad_fragment/invalid): MOVE the
//     value to the `decoder` field (anomaly rules are protocol-wildcard +
//     decoder-bit in xdrop v2.6.1) and delete `protocol`. Idempotent if
//     `decoder` is already set.
//   - protocol maps via decoderToXDropProtocol (tcp_syn/tcp_ack/tcp_rst/
//     tcp_fin → tcp, fragment → all, ip → all) → rewrite protocol
//   - protocol is something else → no change (let xDrop surface error)
//
// Not reached paths (kept for defense-in-depth): `ip` / `ip_other` are
// gated out at the engine dispatch layer before executeXDrop runs (see
// IsXDropCompatibleDecoder), but decoderToXDropProtocol still maps `ip`
// → `all` so an operator who hand-crafts a payload with literal
// "protocol":"ip" gets a working rule instead of a 400.
func normalizeXDropProtocol(body []byte) []byte {
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return body
	}
	proto, ok := m["protocol"].(string)
	if !ok || proto == "" {
		return body
	}
	// Already valid xDrop value — leave alone. Include gre/esp/igmp so
	// custom payloads with literal `"protocol":"gre"` don't get rewritten.
	switch proto {
	case "all", "tcp", "udp", "icmp", "icmpv6", "gre", "esp", "igmp":
		return body
	}
	// Anomaly decoder expanded from {decoder}: move to the xdrop `decoder`
	// field. xdrop anomaly rules are protocol-wildcard + decoder-bit; keeping
	// protocol set to a non-enum value would be rejected.
	if isAnomalyDecoder(proto) {
		delete(m, "protocol")
		bits, _ := m["match_anomaly"].(float64)
		m["match_anomaly"] = int(bits) | xdropAnomalyBit(proto)
		if out, err := json.Marshal(m); err == nil {
			return out
		}
		return body
	}
	if mapped := decoderToXDropProtocol(proto); mapped != "" && mapped != proto {
		m["protocol"] = mapped
		if out, err := json.Marshal(m); err == nil {
			return out
		}
	}
	return body
}

// injectTcpFlags auto-injects tcp_flags and normalizes protocol for the
// TCP-flag family (tcp_syn/tcp_ack/tcp_rst/tcp_fin). Pass-through for
// non-TCP-flag decoders.
//
// Rules:
//   - TCP-flag attack without tcp_flags → inject canonical pattern from
//     tcpFlagDecoderMap + protocol=tcp
//   - TCP-flag attack with tcp_flags already set → keep operator's flags,
//     still ensure protocol=tcp
//   - TCP-flag attack with protocol=<decoder> (from {decoder} expansion) → tcp
//   - non-TCP-flag attack → no changes
func injectTcpFlags(body []byte, attack *store.Attack) []byte {
	canonicalFlags, ok := tcpFlagDecoderMap[attack.DecoderFamily]
	if !ok {
		return body
	}
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return body
	}
	if value, has := m["tcp_flags"]; !has || value == "" {
		m["tcp_flags"] = canonicalFlags
	}
	// Always normalize protocol to tcp (covers bare + {decoder}-expanded cases)
	proto, _ := m["protocol"].(string)
	if proto == "" || proto == attack.DecoderFamily {
		m["protocol"] = "tcp"
	}
	out, err := json.Marshal(m)
	if err != nil {
		return body
	}
	return out
}

func xdropClaimRef(attackID, actionID int) string {
	return fmt.Sprintf("a%d.x%d", attackID, actionID)
}

type xdropDecoderSpecRow struct {
	ExpectedV4, ExpectedV6    string
	Pin                       bool
	ProtocolV4, ProtocolV6    int
	TCPFlagsAll, TCPFlagsNone uint8
}

var xdropDecoderSpec = map[string]xdropDecoderSpecRow{
	"tcp":          {"tcp", "tcp", true, 6, 6, 0, 0},
	"tcp_syn":      {"tcp", "tcp", true, 6, 6, 2, 16},
	"tcp_ack":      {"tcp", "tcp", true, 6, 6, 16, 2},
	"tcp_rst":      {"tcp", "tcp", true, 6, 6, 4, 0},
	"tcp_fin":      {"tcp", "tcp", true, 6, 6, 1, 0},
	"udp":          {"udp", "udp", true, 17, 17, 0, 0},
	"icmp":         {"icmp", "icmpv6", true, 1, 58, 0, 0},
	"gre":          {"gre", "gre", true, 47, 47, 0, 0},
	"esp":          {"esp", "esp", true, 50, 50, 0, 0},
	"igmp":         {"igmp", "igmp", true, 2, 2, 0, 0},
	"fragment":     {"all", "all", true, 0, 0, 0, 0},
	"bad_fragment": {"", "", false, 0, 0, 0, 0},
	"invalid":      {"", "", false, 0, 0, 0, 0},
}

func expectedXDropProtocol(decoder string, dstFamily int) (string, bool) {
	spec := xdropDecoderSpec[decoder]
	if dstFamily == 6 {
		return spec.ExpectedV6, spec.Pin
	}
	return spec.ExpectedV4, spec.Pin
}

func xdropAddressFamily(address string) int {
	ip := net.ParseIP(strings.SplitN(address, "/", 2)[0])
	if ip != nil && ip.To4() == nil {
		return 6
	}
	if ip != nil {
		return 4
	}
	return 0
}

func xdropAnomalyBit(name string) int {
	switch name {
	case "bad_fragment":
		return 1
	case "invalid":
		return 2
	}
	return 0
}

func finalizeXDropV3Body(body []byte, attack *store.Attack, claimRef string) ([]byte, []string) {
	var m map[string]any
	if json.Unmarshal(body, &m) != nil || m == nil {
		return body, nil
	}
	var hints, dropped []string
	drop := func(key string) {
		if _, exists := m[key]; exists {
			delete(m, key)
			dropped = append(dropped, key)
		}
	}
	proto, pin := expectedXDropProtocol(attack.DecoderFamily, xdropAddressFamily(attack.DstIP))
	if pin {
		previous, exists := m["protocol"]
		if previous != proto {
			if !exists {
				previous = "absent"
			}
			hints = append(hints, fmt.Sprintf("protocol pinned: %v→%s", previous, proto))
			m["protocol"] = proto
		}
	} else if isAnomalyDecoder(attack.DecoderFamily) {
		drop("protocol")
	}
	if attack.DecoderFamily == "fragment" && xdropAddressFamily(attack.DstIP) == 4 {
		if value, exists := m["fragment"]; !exists || value == "" {
			m["fragment"] = "frag"
		}
	}
	if name, ok := m["decoder"].(string); ok && xdropAnomalyBit(name) != 0 {
		bits, _ := m["match_anomaly"].(float64)
		m["match_anomaly"] = int(bits) | xdropAnomalyBit(name)
	}
	drop("decoder")
	for _, side := range []string{"dst", "src"} {
		key, cidrKey := side+"_ip", side+"_cidr"
		value, _ := m[key].(string)
		if ip := net.ParseIP(value); ip != nil && (ip.String() == "0.0.0.0" || ip.String() == "::") {
			drop(key)
			continue
		}
		if strings.Contains(value, "/") {
			if cidr, _ := m[cidrKey].(string); cidr != "" {
				drop(key)
			} else if ip, cidr := splitIPOrCIDR(value); cidr != "" {
				m[cidrKey] = cidr
				delete(m, key)
			} else {
				m[key] = ip
			}
		}
	}
	dstCIDR, _ := m["dst_cidr"].(string)
	srcCIDR, _ := m["src_cidr"].(string)
	if dstCIDR != "" || srcCIDR != "" {
		for _, side := range []string{"dst", "src"} {
			if cidr, _ := m[side+"_cidr"].(string); cidr != "" {
				continue
			}
			key := side + "_ip"
			value, _ := m[key].(string)
			if ip := net.ParseIP(value); ip != nil {
				bits := 128
				if ip.To4() != nil {
					bits = 32
				}
				m[side+"_cidr"] = fmt.Sprintf("%s/%d", ip.String(), bits)
				delete(m, key)
			}
		}
	}
	allowed := " src_ip dst_ip src_cidr dst_cidr src_port dst_port protocol ttl dscp icmp_type icmp_code fragment pkt_len tcp_flags match_anomaly action rate_limit enabled comment claim_ref "
	for key, value := range m {
		if value == "" || !strings.Contains(allowed, " "+key+" ") {
			drop(key)
		}
	}
	m["claim_ref"] = claimRef
	if len(dropped) > 0 {
		sort.Strings(dropped)
		hints = append(hints, "dropped: "+strings.Join(dropped, ", "))
	}
	out, _ := json.Marshal(m)
	return out, hints
}
