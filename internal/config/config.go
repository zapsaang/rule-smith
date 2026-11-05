package config

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/zapsaang/rule-smith/internal/fetch"
)

const (
	DefaultDataDir     = "/data"
	DefaultInterval    = 30 * time.Minute
	DefaultConcurrency = 4
	DefaultTimeout     = 20 * time.Second
	DefaultLogLevel    = "info"
	DefaultUserAgent   = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)

var envVarPattern = regexp.MustCompile(`\$\{([a-zA-Z0-9_]+)\}`)

func normalizeExpect(e string) string {
	s := strings.ToLower(strings.TrimSpace(e))
	return strings.ReplaceAll(s, " ", "")
}

func isValidExpect(e string) bool {
	switch normalizeExpect(e) {
	case "ruleset", "clash", "base64", "surge", "adguard", "auto", "sub", "yaml", "base64|yaml", "yaml|base64":
		return true
	default:
		return false
	}
}

func isValidKind(k string) bool {
	switch strings.ToLower(k) {
	case "copy", "ruleset", "clash-provider", "domainset", "mrs", "adguard":
		return true
	default:
		return false
	}
}

type Config struct {
	General GeneralConfig              `toml:"general"`
	UA      map[string]UserAgentConfig `toml:"ua"`
	Sources []Source                   `toml:"source"`
	Targets []Target                   `toml:"target"`
}

type GeneralConfig struct {
	Data        string        `toml:"data"`
	Interval    time.Duration `toml:"interval"`
	Concurrency int           `toml:"concurrency"`
	Timeout     time.Duration `toml:"timeout"`
	LogLevel    string        `toml:"log_level"`
	UserAgent   string        `toml:"user_agent"`
}

type UserAgentConfig struct {
	UserAgent string `toml:"user_agent"`
}

type Source struct {
	ID     string `toml:"id"`
	URL    string `toml:"url"`
	File   string `toml:"file"`
	UA     string `toml:"ua"`
	Expect string `toml:"expect"`
}

type Target struct {
	ID        string   `toml:"id"`
	Kind      string   `toml:"kind"`
	Sources   []string `toml:"sources"`
	Action    string   `toml:"action"`
	Out       string   `toml:"out"`
	SkipTypes []string `toml:"skip_types"`
	Exclude   string   `toml:"exclude"`
}

// LoadFile reads and strictly parses a TOML configuration file.
func LoadFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config file: %w", err)
	}
	return LoadString(string(data))
}

// LoadString parses a TOML string strictly.
func LoadString(content string) (*Config, error) {
	expanded, err := expandEnvStrict(content)
	if err != nil {
		return nil, err
	}

	var cfg Config
	meta, err := toml.Decode(expanded, &cfg)
	if err != nil {
		return nil, fmt.Errorf("decode toml: %w", err)
	}

	undecoded := meta.Undecoded()
	if len(undecoded) > 0 {
		var keys []string
		for _, k := range undecoded {
			keys = append(keys, k.String())
		}
		return nil, fmt.Errorf("unknown config key(s): %s", strings.Join(keys, ", "))
	}

	cfg.applyDefaults()

	if err := cfg.validate(); err != nil {
		return nil, err
	}

	return &cfg, nil
}

func expandEnvStrict(s string) (string, error) {
	var missing []string
	result := envVarPattern.ReplaceAllStringFunc(s, func(match string) string {
		varName := match[2 : len(match)-1]
		val, ok := os.LookupEnv(varName)
		if !ok {
			missing = append(missing, varName)
			return match
		}
		return val
	})

	if len(missing) > 0 {
		return "", fmt.Errorf("environment variable(s) undefined: %s", strings.Join(missing, ", "))
	}
	return result, nil
}

func (c *Config) applyDefaults() {
	if c.General.Data == "" {
		c.General.Data = DefaultDataDir
	}
	if c.General.Interval <= 0 {
		c.General.Interval = DefaultInterval
	}
	if c.General.Concurrency <= 0 {
		c.General.Concurrency = DefaultConcurrency
	}
	if c.General.Timeout <= 0 {
		c.General.Timeout = DefaultTimeout
	}
	if c.General.LogLevel == "" {
		c.General.LogLevel = DefaultLogLevel
	}
	if c.General.UserAgent == "" {
		c.General.UserAgent = DefaultUserAgent
	}

	for i := range c.Sources {
		if c.Sources[i].Expect == "" {
			c.Sources[i].Expect = "auto"
		} else {
			c.Sources[i].Expect = normalizeExpect(c.Sources[i].Expect)
		}
	}
}

func (c *Config) validate() error {
	if strings.ContainsAny(c.General.UserAgent, "\r\n\x00") {
		return fmt.Errorf("general: user_agent contains invalid newline characters")
	}
	for name, u := range c.UA {
		if strings.ContainsAny(u.UserAgent, "\r\n\x00") {
			return fmt.Errorf("ua %s: user_agent contains invalid newline characters", name)
		}
	}

	sourceIDs := make(map[string]bool)
	for i, s := range c.Sources {
		if s.ID == "" {
			return fmt.Errorf("source[%d]: source id is required", i)
		}
		if strings.ContainsAny(s.ID, "/\\") || strings.Contains(s.ID, "..") {
			return fmt.Errorf("source %s: invalid id (must not contain path separators or '..')", s.ID)
		}
		if sourceIDs[s.ID] {
			return fmt.Errorf("source %s: duplicate source id", s.ID)
		}
		sourceIDs[s.ID] = true

		if s.URL != "" && s.File != "" {
			return fmt.Errorf("source %s: url and file are mutually exclusive", s.ID)
		}
		if s.URL == "" && s.File == "" {
			return fmt.Errorf("source %s: either url or file must be specified", s.ID)
		}
		if s.UA != "" {
			if strings.ContainsAny(s.UA, "\r\n\x00") {
				return fmt.Errorf("source %s: ua contains invalid newline characters", s.ID)
			}
		}
		if !isValidExpect(s.Expect) {
			return fmt.Errorf("source %s: invalid expect %q (must be one of: ruleset, clash, base64, surge, adguard, auto, sub, yaml, base64|yaml)", s.ID, s.Expect)
		}
	}

	knownIDs := make(map[string]bool)
	for k := range sourceIDs {
		knownIDs[k] = true
	}

	targetIDs := make(map[string]bool)
	for i, t := range c.Targets {
		if t.ID == "" {
			return fmt.Errorf("target[%d]: target id is required", i)
		}
		if strings.ContainsAny(t.ID, "/\\") || strings.Contains(t.ID, "..") {
			return fmt.Errorf("target %s: invalid id (must not contain path separators or '..')", t.ID)
		}
		if targetIDs[t.ID] || sourceIDs[t.ID] {
			return fmt.Errorf("target %s: duplicate id", t.ID)
		}
		targetIDs[t.ID] = true

		if t.Kind == "" {
			return fmt.Errorf("target %s: kind is required", t.ID)
		}
		if !isValidKind(t.Kind) {
			return fmt.Errorf("target %s: invalid kind %q (must be one of: copy, ruleset, clash-provider, domainset, mrs, adguard)", t.ID, t.Kind)
		}
		if len(t.SkipTypes) > 0 && strings.ToLower(t.Kind) != "ruleset" {
			return fmt.Errorf("target %s: skip_types is only supported for ruleset targets", t.ID)
		}
		if t.Out == "" {
			return fmt.Errorf("target %s: target out path is required", t.ID)
		}
		if len(t.Sources) == 0 {
			return fmt.Errorf("target %s: target sources is required", t.ID)
		}

		for _, src := range t.Sources {
			if !knownIDs[src] {
				return fmt.Errorf("target %s: referenced source %q does not exist or is declared after this target", t.ID, src)
			}
		}

		// A target can be referenced by subsequent targets
		knownIDs[t.ID] = true
	}

	return nil
}

// CheckLocalFiles validates that all local files referenced by sources and targets
// strictly exist, are within cfg.General.Data, are non-empty, and contain valid UTF-8.
func (c *Config) CheckLocalFiles() error {
	for _, s := range c.Sources {
		if s.File != "" {
			if _, err := fetch.ReadLocalFile(c.General.Data, s.File); err != nil {
				return fmt.Errorf("source %s: local file %q invalid: %w", s.ID, s.File, err)
			}
		}
	}

	for _, t := range c.Targets {
		if t.Exclude != "" {
			if _, err := fetch.ReadLocalFile(c.General.Data, t.Exclude); err != nil {
				return fmt.Errorf("target %s: exclude file %q invalid: %w", t.ID, t.Exclude, err)
			}
		}
	}

	return nil
}
