package render

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/zapsaang/rule-smith/internal/normalize"
)

// RenderCopy returns input bytes verbatim without alteration.
func RenderCopy(data []byte) []byte {
	return data
}

// RenderRuleset formats normalized rules for standard ruleset files (.list).
func RenderRuleset(rules []*normalize.Rule, action string) []byte {
	var buf bytes.Buffer
	for _, r := range rules {
		buf.WriteString(r.FormatRuleset(action))
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

// RenderClashProvider formats normalized rules into Clash Rule Provider YAML format.
func RenderClashProvider(rules []*normalize.Rule) []byte {
	var buf bytes.Buffer
	buf.WriteString("payload:\n")
	for _, r := range rules {
		// In clash provider payload, action is not included
		var line string
		if r.IsLogic {
			line = r.Raw
		} else {
			line = r.Type + "," + r.Payload
			if r.NoResolve {
				line += ",no-resolve"
			}
		}
		buf.WriteString("  - '" + line + "'\n")
	}
	return buf.Bytes()
}

// RenderDomainset formats DOMAIN and DOMAIN-SUFFIX rules into domainset format.
// Other rule types (like IP-CIDR) are ignored for domainset.
func RenderDomainset(rules []*normalize.Rule) []byte {
	var buf bytes.Buffer
	for _, r := range rules {
		switch r.Type {
		case "DOMAIN":
			buf.WriteString(r.Payload)
			buf.WriteByte('\n')
		case "DOMAIN-SUFFIX":
			buf.WriteByte('.')
			buf.WriteString(r.Payload)
			buf.WriteByte('\n')
		}
	}
	return buf.Bytes()
}

// RenderAdguard formats rules and exclude domains into AdGuard Home filter syntax.
func RenderAdguard(rules []*normalize.Rule, excludeLines []string) []byte {
	var buf bytes.Buffer

	// 1. Exceptions first (@@||domain^$important)
	for _, ex := range excludeLines {
		ex = strings.TrimSpace(ex)
		if ex == "" || strings.HasPrefix(ex, "#") || strings.HasPrefix(ex, "!") {
			continue
		}
		if strings.HasPrefix(ex, "@@") {
			buf.WriteString(ex)
		} else if strings.HasPrefix(ex, "||") {
			buf.WriteString("@@" + ex)
			if !strings.Contains(ex, "$") {
				buf.WriteString("^$important")
			}
		} else {
			buf.WriteString("@@||" + ex + "^$important")
		}
		buf.WriteByte('\n')
	}

	// 2. Rules
	for _, r := range rules {
		if strings.HasPrefix(r.Payload, "||") {
			buf.WriteString(r.Payload)
		} else if strings.Contains(r.Payload, "$") {
			if !strings.HasPrefix(r.Payload, "||") {
				buf.WriteString("||" + r.Payload)
			} else {
				buf.WriteString(r.Payload)
			}
		} else {
			switch r.Type {
			case "DOMAIN", "DOMAIN-SUFFIX":
				buf.WriteString("||" + r.Payload + "^")
			default:
				continue
			}
		}
		buf.WriteByte('\n')
	}

	return buf.Bytes()
}

// CompileMRS invokes mihomo/clash_core to compile a domainset text file into a binary .mrs file.
func CompileMRS(ctx context.Context, clashCorePath, inTextPath, outMRSPath string) error {
	cmd := exec.CommandContext(ctx, clashCorePath, "convert-ruleset", "domain", "text", inTextPath, outMRSPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("compile mrs with %s: %w, output: %s", clashCorePath, err, string(out))
	}

	fi, err := os.Stat(outMRSPath)
	if err != nil {
		return fmt.Errorf("stat output mrs %s: %w", outMRSPath, err)
	}
	if fi.Size() == 0 {
		return fmt.Errorf("compiled mrs file %s is empty", outMRSPath)
	}

	return nil
}
