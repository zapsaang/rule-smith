package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/zapsaang/rule-smith/internal/check"
	"github.com/zapsaang/rule-smith/internal/config"
	"github.com/zapsaang/rule-smith/internal/fetch"
	"github.com/zapsaang/rule-smith/internal/guard"
	"github.com/zapsaang/rule-smith/internal/normalize"
	"github.com/zapsaang/rule-smith/internal/parse"
	"github.com/zapsaang/rule-smith/internal/publish"
	"github.com/zapsaang/rule-smith/internal/render"
)

var (
	tokenQueryPattern = regexp.MustCompile(`(?i)([?&](?:[a-zA-Z0-9_-]*(?:token|key|secret|password|auth))=)[^&]+`)
	userinfoPattern   = regexp.MustCompile(`(://[^:]+:)[^@]+(@)`)
)

func maskSensitive(s string) string {
	s = tokenQueryPattern.ReplaceAllString(s, `${1}***`)
	s = userinfoPattern.ReplaceAllString(s, `${1}***${2}`)
	return s
}

type Engine struct {
	cfg         *config.Config
	httpFetcher *fetch.HTTPFetcher
	publisher   *publish.Publisher
}

type sourceResult struct {
	id       string
	body     []byte
	status   string
	bytes    int
	sha256   string
	ua       string
	detected string
	err      error
}

func NewEngine(cfg *config.Config) *Engine {
	return &Engine{
		cfg:         cfg,
		httpFetcher: fetch.NewHTTPFetcher(cfg.General.Timeout, cfg.General.UserAgent),
		publisher:   publish.NewPublisher(cfg.General.Data),
	}
}

// Build executes a single build cycle.
func (e *Engine) Build(ctx context.Context, forceTarget string) (*publish.LastRun, error) {
	startTime := time.Now()
	slog.Info("starting rulesmith build", "stage", "build", "concurrency", e.cfg.General.Concurrency)

	// Step 1: Fetch and validate all sources concurrently
	sourceResults, err := e.fetchSources(ctx, forceTarget)
	if err != nil {
		return nil, fmt.Errorf("fetch sources: %w", err)
	}

	sourceBodies := make(map[string][]byte)
	sourceStatuses := make(map[string]publish.SourceStatus)
	for _, res := range sourceResults {
		if res.status == "no-baseline" || res.err != nil {
			return nil, fmt.Errorf("source %s failed: %s (%w)", res.id, res.status, res.err)
		}
		sourceBodies[res.id] = res.body
		sourceStatuses[res.id] = publish.SourceStatus{
			Status:   res.status,
			Bytes:    res.bytes,
			SHA256:   res.sha256,
			UA:       res.ua,
			Detected: res.detected,
		}
	}

	// Step 2: Prepare temporary build directory
	buildDir, buildID, err := e.publisher.PrepareBuild()
	if err != nil {
		return nil, fmt.Errorf("prepare build: %w", err)
	}

	var committed bool
	defer func() {
		if !committed {
			_ = e.publisher.AbortBuild(buildID)
		}
	}()

	// Step 3: Process targets in declared sequence
	targetOutputs := make(map[string][]byte)
	targetStatuses := make(map[string]publish.TargetStatus)

	for _, tgt := range e.cfg.Targets {
		slog.Info("rendering target", "stage", "render", "id", tgt.ID, "kind", tgt.Kind, "out", tgt.Out)

		targetOutPath, err := fetch.SafeJoin(buildDir, tgt.Out)
		if err != nil {
			return nil, fmt.Errorf("target %s invalid out path %s: %w", tgt.ID, tgt.Out, err)
		}

		// Gather inputs from sources or previously rendered targets
		var inputLines []string
		var rawCombinedBytes []byte
		for _, srcID := range tgt.Sources {
			var body []byte
			if b, ok := sourceBodies[srcID]; ok {
				body = b
			} else if b, ok := targetOutputs[srcID]; ok {
				body = b
			} else {
				return nil, fmt.Errorf("target %s: referenced source %q has no data", tgt.ID, srcID)
			}

			bodyClean := bytes.TrimPrefix(body, []byte("\xef\xbb\xbf"))
			if len(rawCombinedBytes) > 0 && !bytes.HasSuffix(rawCombinedBytes, []byte("\n")) {
				rawCombinedBytes = append(rawCombinedBytes, '\n')
			}
			rawCombinedBytes = append(rawCombinedBytes, bodyClean...)
			lines := strings.Split(string(bodyClean), "\n")
			for _, l := range lines {
				l = strings.TrimSpace(l)
				if l != "" {
					inputLines = append(inputLines, l)
				}
			}
		}

		// Load exclusions if defined
		var excludeRegexes []*regexp.Regexp
		var excludeLines []string
		if tgt.Exclude != "" {
			exData, err := fetch.ReadLocalFile(e.cfg.General.Data, tgt.Exclude)
			if err != nil {
				return nil, fmt.Errorf("target %s read exclude file %s: %w", tgt.ID, tgt.Exclude, err)
			}
			for _, line := range strings.Split(string(exData), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
					continue
				}
				excludeLines = append(excludeLines, line)
				if re, err := regexp.Compile(line); err == nil {
					excludeRegexes = append(excludeRegexes, re)
				}
			}
		}

		var rendered []byte
		var entryCount int

		switch tgt.Kind {
		case "copy":
			rendered = render.RenderCopy(rawCombinedBytes)
			entryCount = len(inputLines)
		case "ruleset":
			rules, _ := normalize.NormalizeLines(inputLines, tgt.Action, excludeRegexes, tgt.SkipTypes)
			rendered = render.RenderRuleset(rules, tgt.Action)
			entryCount = len(rules)
		case "clash-provider":
			rules, _ := normalize.NormalizeLines(inputLines, "", excludeRegexes, nil)
			rendered = render.RenderClashProvider(rules)
			entryCount = len(rules)
		case "domainset":
			rules, _ := normalize.NormalizeLines(inputLines, "", excludeRegexes, nil)
			rendered = render.RenderDomainset(rules)
			entryCount = len(strings.Split(strings.TrimSpace(string(rendered)), "\n"))
		case "adguard":
			rules, _ := normalize.NormalizeLines(inputLines, "", excludeRegexes, nil)
			rendered = render.RenderAdguard(rules, excludeLines)
			entryCount = len(rules) + len(excludeLines)
		case "mrs":
			// mrs converts domainset text to binary mrs
			// First, ensure parent directory of targetOutPath exists
			if err := os.MkdirAll(filepath.Dir(targetOutPath), 0755); err != nil {
				return nil, fmt.Errorf("target %s mkdir parent: %w", tgt.ID, err)
			}

			// We need a domainset input file. Write rawCombinedBytes to a temp file in buildDir atomically
			tmpTextPath := targetOutPath + ".input.txt"
			if err := publish.WriteFileAtomic(tmpTextPath, rawCombinedBytes); err != nil {
				return nil, fmt.Errorf("target %s write mrs input text: %w", tgt.ID, err)
			}

			corePath := e.findClashCore()
			if corePath == "" {
				return nil, fmt.Errorf("target %s: clash_core binary not found for mrs compilation", tgt.ID)
			}

			if err := render.CompileMRS(ctx, corePath, tmpTextPath, targetOutPath); err != nil {
				_ = os.Remove(tmpTextPath)
				return nil, fmt.Errorf("target %s compile mrs: %w", tgt.ID, err)
			}
			_ = os.Remove(tmpTextPath)

			mrsBytes, err := os.ReadFile(targetOutPath)
			if err != nil {
				return nil, fmt.Errorf("target %s read mrs output: %w", tgt.ID, err)
			}
			rendered = mrsBytes
			entryCount = len(inputLines)
		default:
			return nil, fmt.Errorf("target %s: unknown kind %q", tgt.ID, tgt.Kind)
		}

		if tgt.Kind != "mrs" {
			if err := publish.WriteFileAtomic(targetOutPath, rendered); err != nil {
				return nil, fmt.Errorf("target %s write output: %w", tgt.ID, err)
			}
		}

		targetOutputs[tgt.ID] = rendered
		targetStatuses[tgt.Out] = publish.TargetStatus{
			Entries: entryCount,
			SHA256:  computeSHA256(rendered),
		}
	}

	// Step 4: Commit build atomically
	duration := time.Since(startTime).Milliseconds()
	lastRun := &publish.LastRun{
		At:         startTime.UTC(),
		DurationMS: duration,
		Sources:    sourceStatuses,
		Targets:    targetStatuses,
	}

	if err := e.publisher.CommitBuild(buildID, lastRun); err != nil {
		return nil, fmt.Errorf("commit build: %w", err)
	}
	committed = true

	slog.Info("rulesmith build finished successfully", "stage", "build", "duration_ms", duration, "targets", len(targetStatuses))
	return lastRun, nil
}

func (e *Engine) fetchSources(ctx context.Context, forceTarget string) ([]sourceResult, error) {
	sem := make(chan struct{}, e.cfg.General.Concurrency)
	results := make([]sourceResult, len(e.cfg.Sources))
	var wg sync.WaitGroup

	for i, src := range e.cfg.Sources {
		wg.Add(1)
		go func(idx int, s config.Source) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			forceThis := (forceTarget == "*" || forceTarget == "all" || forceTarget == "true" || forceTarget == s.ID)
			results[idx] = e.processSingleSource(ctx, s, forceThis)
		}(i, src)
	}

	wg.Wait()
	return results, nil
}

func (e *Engine) processSingleSource(ctx context.Context, src config.Source, force bool) sourceResult {
	cachePath := filepath.Join(e.cfg.General.Data, "cache/sources", src.ID+".body")
	oldBytes := 0
	if fi, err := os.Stat(cachePath); err == nil {
		oldBytes = int(fi.Size())
	}

	uaName := "default"
	var ua string
	trimmedUA := strings.TrimSpace(src.UA)
	if trimmedUA != "" {
		uaName = trimmedUA
		if u, ok := e.cfg.UA[trimmedUA]; ok {
			ua = u.UserAgent
		} else {
			ua = trimmedUA
		}
	}

	var raw []byte
	var fetchErr error

	if src.URL != "" {
		raw, fetchErr = e.httpFetcher.Fetch(ctx, src.URL, ua, src.Expect)
	} else if src.File != "" {
		raw, fetchErr = fetch.ReadLocalFile(e.cfg.General.Data, src.File)
	}

	var rejectReason string
	var detectedKind string

	if fetchErr != nil {
		if errors.Is(fetchErr, os.ErrNotExist) {
			rejectReason = "missing"
		} else if errors.Is(fetchErr, fetch.ErrEmpty) {
			rejectReason = "rejected-check:empty"
		} else if errors.Is(fetchErr, fetch.ErrInvalidUTF8) {
			rejectReason = "rejected-check:invalid-utf8"
		} else if strings.Contains(fetchErr.Error(), "wrong-type") {
			rejectReason = "rejected-check:wrong-type"
		} else if strings.Contains(fetchErr.Error(), "truncated") {
			rejectReason = "rejected-check:truncated"
		} else {
			rejectReason = "rejected-fetch:" + maskSensitive(fetchErr.Error())
		}
	} else {
		// Detect kind if auto or empty
		expectKind := src.Expect
		if expectKind == "" || strings.ToLower(expectKind) == "auto" {
			detectedKind = parse.Detect(raw)
			if detectedKind != "" {
				expectKind = detectedKind
			} else {
				rejectReason = "rejected-check:bad-structure"
			}
		}

		// Hard checks
		if rejectReason == "" {
			reason, err := check.ValidateContent(raw, expectKind)
			if err != nil || reason != "" {
				rejectReason = "rejected-check:" + reason
			} else {
				// Volume guardrail
				if err := guard.CheckVolume(oldBytes, len(raw), force); err != nil {
					rejectReason = "rejected-shrink"
				}
			}
		}
	}

	// If successfully passed checks and volume
	if rejectReason == "" {
		// Update cache
		_ = publish.WriteFileAtomic(cachePath, raw)
		return sourceResult{
			id:       src.ID,
			body:     raw,
			status:   "ok",
			bytes:    len(raw),
			sha256:   computeSHA256(raw),
			ua:       uaName,
			detected: detectedKind,
		}
	}

	// Fallback to cache
	cached, err := os.ReadFile(cachePath)
	if err == nil && len(cached) > 0 {
		slog.Warn("source failed, falling back to cache", "stage", "fetch", "source", src.ID, "reason", rejectReason)
		return sourceResult{
			id:       src.ID,
			body:     cached,
			status:   rejectReason,
			bytes:    len(cached),
			sha256:   computeSHA256(cached),
			ua:       uaName,
			detected: detectedKind,
		}
	}

	// No baseline available
	slog.Error("source failed with no baseline cache available", "stage", "fetch", "source", src.ID, "reason", rejectReason)
	return sourceResult{
		id:       src.ID,
		status:   "no-baseline",
		ua:       uaName,
		detected: detectedKind,
		err:      fmt.Errorf("source %s failed with reason %s and no cached baseline exists", src.ID, rejectReason),
	}
}

func (e *Engine) findClashCore() string {
	// 1. Data dir
	dataCore := filepath.Join(e.cfg.General.Data, "clash/clash_core")
	if fi, err := os.Stat(dataCore); err == nil && !fi.IsDir() {
		return dataCore
	}
	// 2. test_case/data/clash/clash_core
	testCore := "test_case/data/clash/clash_core"
	if fi, err := os.Stat(testCore); err == nil && !fi.IsDir() {
		return testCore
	}
	// 3. System PATH
	if p, err := exec.LookPath("clash_core"); err == nil {
		return p
	}
	if p, err := exec.LookPath("mihomo"); err == nil {
		return p
	}
	return ""
}

func computeSHA256(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}
