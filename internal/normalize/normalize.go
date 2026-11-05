package normalize

import (
	"regexp"
	"strings"
)

var validDomainPattern = regexp.MustCompile(`^(?i:[a-z0-9](?:[a-z0-9-_]*[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-_]*[a-z0-9])?$`)

func isValidDomain(s string) bool {
	if strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	return validDomainPattern.MatchString(s)
}

func isValidRuleType(t string) bool {
	switch t {
	case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD",
		"IP-CIDR", "IP6-CIDR",
		"GEOIP", "IP-ASN",
		"USER-AGENT", "PROCESS-NAME":
		return true
	default:
		return false
	}
}

type Rule struct {
	Raw       string
	IsLogic   bool
	Type      string
	Payload   string
	Action    string
	NoResolve bool
}

// Key returns a canonical deduplication key for this rule.
func (r *Rule) Key() string {
	if r.IsLogic {
		return r.Raw
	}
	nr := ""
	if r.NoResolve {
		nr = ",no-resolve"
	}
	return r.Type + "," + strings.ToLower(r.Payload) + nr
}

// FormatRuleset returns the standard ruleset representation (e.g. TYPE,PAYLOAD,ACTION[,no-resolve]).
func (r *Rule) FormatRuleset(targetAction string) string {
	if r.IsLogic {
		return r.Raw
	}

	action := targetAction
	if action == "" {
		action = r.Action
	}

	var parts []string
	parts = append(parts, r.Type, r.Payload)
	if action != "" {
		parts = append(parts, action)
	}
	if r.NoResolve {
		parts = append(parts, "no-resolve")
	}

	return strings.Join(parts, ",")
}

// ParseAndNormalizeLine parses and normalizes a single rule line.
// Returns (rule, true) if valid, or (nil, false) if invalid, empty, or discarded.
func ParseAndNormalizeLine(line, targetAction string) (*Rule, bool) {
	line = strings.TrimPrefix(line, "\xef\xbb\xbf")
	// Strip comments (# and //)
	if idx := strings.Index(line, "#"); idx != -1 {
		line = line[:idx]
	}
	if idx := strings.Index(line, "//"); idx != -1 {
		line = line[:idx]
	}
	line = strings.TrimSpace(line)
	line = strings.TrimPrefix(line, "\xef\xbb\xbf")
	if line == "" {
		return nil, false
	}

	// Discard lines containing <, >, or \
	if strings.ContainsAny(line, "<>\\") {
		return nil, false
	}

	upper := strings.ToUpper(line)
	if strings.HasPrefix(upper, "AND,") || strings.HasPrefix(upper, "AND(") ||
		strings.HasPrefix(upper, "OR,") || strings.HasPrefix(upper, "OR(") ||
		strings.HasPrefix(upper, "NOT,") || strings.HasPrefix(upper, "NOT(") {
		return &Rule{
			Raw:     line,
			IsLogic: true,
		}, true
	}

	rawParts := strings.Split(line, ",")
	var parts []string
	for _, p := range rawParts {
		parts = append(parts, strings.TrimSpace(p))
	}

	var ruleType, payload, origAction string
	var noResolve bool

	if len(parts) == 1 {
		single := parts[0]
		switch {
		case strings.HasPrefix(single, "+."):
			ruleType = "DOMAIN-SUFFIX"
			payload = strings.TrimPrefix(single, "+.")
			if !isValidDomain(payload) {
				return nil, false
			}
		case strings.HasPrefix(single, "."):
			ruleType = "DOMAIN-SUFFIX"
			payload = strings.TrimPrefix(single, ".")
			if !isValidDomain(payload) {
				return nil, false
			}
		case strings.HasPrefix(single, "full:"):
			ruleType = "DOMAIN"
			payload = strings.TrimPrefix(single, "full:")
			if !isValidDomain(payload) {
				return nil, false
			}
		default:
			if !isValidDomain(single) {
				return nil, false
			}
			ruleType = "DOMAIN"
			payload = single
		}
	} else {
		first := strings.ToUpper(parts[0])
		payload = parts[1]

		for _, extra := range parts[2:] {
			if strings.EqualFold(extra, "no-resolve") {
				noResolve = true
			} else if origAction == "" {
				origAction = extra
			}
		}

		switch first {
		case "HOST":
			ruleType = "DOMAIN"
		case "HOST-SUFFIX":
			ruleType = "DOMAIN-SUFFIX"
		case "HOST-WILDCARD":
			ruleType = "DOMAIN-SUFFIX"
			payload = strings.TrimPrefix(payload, "*.")
		case "IP-CIDR6":
			ruleType = "IP6-CIDR"
		default:
			ruleType = first
		}

		if !isValidRuleType(ruleType) {
			return nil, false
		}
	}

	if ruleType == "" || payload == "" {
		return nil, false
	}

	return &Rule{
		Type:      ruleType,
		Payload:   payload,
		Action:    origAction,
		NoResolve: noResolve,
	}, true
}

// NormalizeLines normalizes a list of rule lines, applies exclusion regexes and skipTypes,
// and deduplicates rules per target while preserving upstream order.
func NormalizeLines(lines []string, targetAction string, excludeRegex []*regexp.Regexp, skipTypes []string) ([]*Rule, int) {
	skipMap := make(map[string]bool)
	for _, st := range skipTypes {
		skipMap[strings.ToUpper(st)] = true
	}

	var result []*Rule
	seen := make(map[string]bool)
	discardedCount := 0

	for _, rawLine := range lines {
		rule, ok := ParseAndNormalizeLine(rawLine, targetAction)
		if !ok {
			// Count lines with invalid characters or syntax as discarded
			if strings.ContainsAny(rawLine, "<>\\") {
				discardedCount++
			}
			continue
		}

		if rule.IsLogic {
			key := rule.Key()
			if !seen[key] {
				seen[key] = true
				result = append(result, rule)
			}
			continue
		}

		if skipMap[rule.Type] {
			continue
		}

		// Check exclusion regex against payload
		matched := false
		for _, re := range excludeRegex {
			if re.MatchString(rule.Payload) {
				matched = true
				break
			}
		}
		if matched {
			continue
		}

		key := rule.Key()
		if !seen[key] {
			seen[key] = true
			result = append(result, rule)
		}
	}

	return result, discardedCount
}
