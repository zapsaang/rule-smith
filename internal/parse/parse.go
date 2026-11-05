package parse

import (
	"encoding/base64"
	"regexp"
	"strings"
	"unicode/utf8"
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
		"snell://",
		"wireguard://",
		"wg://",
		"socks5://",
		"socks://",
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

	whitespacePattern = regexp.MustCompile(`\s+`)
)

func isClash(content string) bool {
	lines := strings.Split(content, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		line = strings.TrimPrefix(line, "\xef\xbb\xbf")
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") || strings.HasPrefix(line, ";") {
			continue
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "proxies:") || strings.HasPrefix(lower, "proxy-providers:") {
			return true
		}
	}
	return false
}

func isSurge(content string) bool {
	lines := strings.Split(content, "\n")
	inProxySection := false
	for _, line := range lines {
		line = strings.TrimSpace(line)
		line = strings.TrimPrefix(line, "\xef\xbb\xbf")
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.EqualFold(line, "[Proxy]") {
			inProxySection = true
			continue
		}
		if inProxySection {
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
				inProxySection = false
				continue
			}
			if strings.Contains(line, "=") {
				return true
			}
		}
	}
	return false
}

func isSingBox(content string) bool {
	lines := strings.Split(content, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		line = strings.TrimPrefix(line, "\xef\xbb\xbf")
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(strings.ToLower(line), "outbounds:") {
			return true
		}
	}
	return false
}

// Detect determines the kind (clash, surge, base64, adguard, ruleset) of given content
// using a deterministic ambiguity resolution order. Returns empty string if unknown.
func Detect(data []byte) string {
	content := strings.TrimSpace(string(data))
	if len(content) == 0 {
		return ""
	}

	// 1. Clash: explicit proxies / proxy-providers keywords
	if isClash(content) {
		return "clash"
	}

	// 2. Surge: [Proxy] section with proxy definitions
	if isSurge(content) {
		return "surge"
	}

	// 3. Base64: share links or base64 decodable stream
	if isBase64OrShareLinks(content) {
		return "base64"
	}

	// 4. AdGuard: filter rules like @@||, ||domain^, modifiers $important, $third-party, hosts
	if isAdguard(content) {
		return "adguard"
	}

	// 5. Ruleset: standard ruleset keywords or domain lists
	if isRuleset(content) {
		return "ruleset"
	}

	// 6. Sing-box / YAML subscription: outbounds keyword
	if isSingBox(content) {
		return "yaml"
	}

	return ""
}

func hasShareProtocolPrefix(text string) bool {
	lines := strings.Split(text, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		line = strings.TrimPrefix(line, "\xef\xbb\xbf")
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") || strings.HasPrefix(line, ";") {
			continue
		}
		lowerLine := strings.ToLower(line)
		for _, proto := range shareProtocols {
			if strings.HasPrefix(lowerLine, proto) {
				return true
			}
		}
	}
	return false
}

func isBase64OrShareLinks(content string) bool {
	if hasShareProtocolPrefix(content) {
		return true
	}

	clean := whitespacePattern.ReplaceAllString(content, "")
	clean = strings.TrimPrefix(clean, "\xef\xbb\xbf")
	if len(clean) >= 16 {
		decodeCandidates := []func(string) ([]byte, error){
			base64.StdEncoding.DecodeString,
			base64.RawStdEncoding.DecodeString,
			base64.URLEncoding.DecodeString,
			base64.RawURLEncoding.DecodeString,
		}

		for _, decode := range decodeCandidates {
			dec, err := decode(clean)
			if err == nil && len(dec) > 0 && utf8.Valid(dec) {
				decStr := string(dec)
				if hasShareProtocolPrefix(decStr) {
					return true
				}
				if strings.Contains(decStr, "proxies:") || strings.Contains(decStr, "proxy-providers:") ||
					strings.Contains(decStr, "outbounds:") || strings.Contains(decStr, "servers:") || strings.Contains(decStr, "nodes:") {
					return true
				}
			}
		}
	}

	return false
}

func isAdguard(content string) bool {
	lines := strings.Split(content, "\n")
	adgRuleCount := 0
	for _, line := range lines {
		line = strings.TrimSpace(line)
		line = strings.TrimPrefix(line, "\xef\xbb\xbf")
		if line == "" || strings.HasPrefix(line, "!") || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "@@") || strings.HasPrefix(line, "||") || strings.HasPrefix(line, "|") ||
			strings.Contains(line, "$important") || strings.Contains(line, "$third-party") ||
			strings.HasSuffix(line, "^") || strings.Contains(line, "^$") {
			adgRuleCount++
			continue
		}
		if strings.HasPrefix(line, "0.0.0.0 ") || strings.HasPrefix(line, "127.0.0.1 ") {
			adgRuleCount++
			continue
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
