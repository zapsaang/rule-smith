package parse

import (
	"encoding/base64"
	"regexp"
	"strings"
)

var (
	shareProtocols = []string{
		"vmess://",
		"vless://",
		"ss://",
		"ssr://",
		"trojan://",
		"hysteria://",
		"hysteria2://",
		"hy2://",
		"tuic://",
	}

	rulesetKeywords = []string{
		"DOMAIN,",
		"DOMAIN-SUFFIX,",
		"DOMAIN-KEYWORD,",
		"IP-CIDR,",
		"IP-CIDR6,",
		"IP6-CIDR,",
		"GEOIP,",
		"USER-AGENT,",
		"PROCESS-NAME,",
		"IP-ASN,",
	}
)

// Detect determines the kind (clash, surge, base64, adguard, ruleset) of given content
// using a deterministic ambiguity resolution order. Returns empty string if unknown.
func Detect(data []byte) string {
	content := strings.TrimSpace(string(data))
	if len(content) == 0 {
		return ""
	}

	// 1. Clash: explicit proxies / proxy-providers keywords
	if strings.Contains(content, "proxies:") || strings.Contains(content, "proxy-providers:") {
		return "clash"
	}

	// 2. Surge: [Proxy] section
	if strings.Contains(content, "[Proxy]") {
		return "surge"
	}

	// 3. Base64: share links or base64 decodable stream
	if isBase64OrShareLinks(content) {
		return "base64"
	}

	// 4. AdGuard: filter rules like @@||, ||domain^, modifiers $important, $third-party
	if isAdguard(content) {
		return "adguard"
	}

	// 5. Ruleset: standard ruleset keywords or domain lists
	if isRuleset(content) {
		return "ruleset"
	}

	return ""
}

func isBase64OrShareLinks(content string) bool {
	for _, proto := range shareProtocols {
		if strings.Contains(content, proto) {
			return true
		}
	}

	clean := regexp.MustCompile(`\s+`).ReplaceAllString(content, "")
	if len(clean) >= 16 {
		if dec, err := base64.StdEncoding.DecodeString(clean); err == nil && len(dec) > 0 {
			return true
		}
		if dec, err := base64.RawStdEncoding.DecodeString(clean); err == nil && len(dec) > 0 {
			return true
		}
		if dec, err := base64.URLEncoding.DecodeString(clean); err == nil && len(dec) > 0 {
			return true
		}
		if dec, err := base64.RawURLEncoding.DecodeString(clean); err == nil && len(dec) > 0 {
			return true
		}
	}

	return false
}

func isAdguard(content string) bool {
	lines := strings.Split(content, "\n")
	adgRuleCount := 0
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "!") || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "@@||") || strings.HasPrefix(line, "||") {
			adgRuleCount++
		} else if strings.Contains(line, "$important") || strings.Contains(line, "$third-party") {
			adgRuleCount++
		}
	}
	return adgRuleCount > 0
}

func isRuleset(content string) bool {
	lines := strings.Split(content, "\n")
	ruleCount := 0
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") || strings.HasPrefix(line, ";") {
			continue
		}

		upper := strings.ToUpper(line)
		hasKeyword := false
		for _, kw := range rulesetKeywords {
			if strings.HasPrefix(upper, kw) {
				hasKeyword = true
				break
			}
		}

		if hasKeyword {
			ruleCount++
		} else if strings.HasPrefix(line, "+.") || strings.HasPrefix(line, ".") || strings.HasPrefix(line, "full:") {
			ruleCount++
		}
	}

	return ruleCount > 0
}
