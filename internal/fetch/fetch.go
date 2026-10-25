package fetch

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// MaxBodySize defines the maximum allowed size (64 MB) for a single rule/subscription file.
	MaxBodySize = 64 << 20
)

var (
	ErrPathEscape  = errors.New("path escapes root directory")
	ErrTooLarge    = errors.New("file exceeds maximum size limit (64MB)")
	ErrEmpty       = errors.New("empty")
	ErrInvalidUTF8 = errors.New("invalid UTF-8 encoding")
)

// SafeJoin joins subPath onto base and verifies that the resulting clean path
// stays strictly within base directory, explicitly rejecting absolute paths and directory traversal.
func SafeJoin(base, subPath string) (string, error) {
	if filepath.IsAbs(subPath) || strings.HasPrefix(subPath, "/") || strings.HasPrefix(subPath, "\\") {
		return "", ErrPathEscape
	}

	cleanBase := filepath.Clean(base)
	joined := filepath.Clean(filepath.Join(cleanBase, subPath))

	rel, err := filepath.Rel(cleanBase, joined)
	if err != nil || strings.HasPrefix(rel, "..") || rel == ".." {
		return "", ErrPathEscape
	}

	// Resolve symlinks if target exists to ensure it does not escape base directory
	if _, err := os.Lstat(joined); err == nil {
		evalTarget, err := filepath.EvalSymlinks(joined)
		if err != nil {
			return "", fmt.Errorf("eval symlinks %s: %w", joined, err)
		}
		evalBase, err := filepath.EvalSymlinks(cleanBase)
		if err != nil {
			evalBase = cleanBase
		}
		evalRel, err := filepath.Rel(evalBase, evalTarget)
		if err != nil || strings.HasPrefix(evalRel, "..") || evalRel == ".." {
			return "", ErrPathEscape
		}
	}

	return joined, nil
}

// ReadLocalFile safely reads a file within dataDir, validating size, UTF-8 encoding,
// stripping BOM, and standardizing line endings to LF (\n).
func ReadLocalFile(dataDir, subPath string) ([]byte, error) {
	fullPath, err := SafeJoin(dataDir, subPath)
	if err != nil {
		return nil, fmt.Errorf("safe join: %w", err)
	}

	fi, err := os.Stat(fullPath)
	if err != nil {
		return nil, err
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("%s is a directory", subPath)
	}
	if fi.Size() == 0 {
		return nil, ErrEmpty
	}
	if fi.Size() > MaxBodySize {
		return nil, ErrTooLarge
	}

	raw, err := os.ReadFile(fullPath)
	if err != nil {
		return nil, err
	}

	// Strip BOM
	if bytes.HasPrefix(raw, []byte("\xef\xbb\xbf")) {
		raw = raw[3:]
	}

	// Validate UTF-8 strictly
	if !utf8.Valid(raw) {
		return nil, ErrInvalidUTF8
	}

	// Normalize CRLF and CR to LF
	raw = bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	raw = bytes.ReplaceAll(raw, []byte("\r"), []byte("\n"))

	return raw, nil
}

// HTTPFetcher handles HTTP requests with timeouts, per-source UA overrides, and decompression.
type HTTPFetcher struct {
	defaultUA string
	client    *http.Client
}

// NewHTTPFetcher creates a new HTTPFetcher instance.
func NewHTTPFetcher(timeout time.Duration, defaultUA string) *HTTPFetcher {
	return &HTTPFetcher{
		defaultUA: defaultUA,
		client: &http.Client{
			Timeout: timeout,
		},
	}
}

// Fetch retrieves the resource at urlStr, handling headers, decompression, single retry, and basic type checks.
func (f *HTTPFetcher) Fetch(ctx context.Context, urlStr, uaOverride, expect string) ([]byte, error) {
	ua := f.defaultUA
	if uaOverride != "" {
		ua = uaOverride
	}

	doFetch := func() (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
		if err != nil {
			return nil, fmt.Errorf("create request: %w", err)
		}
		req.Header.Set("User-Agent", ua)
		req.Header.Set("Accept-Encoding", "gzip, deflate")
		return f.client.Do(req)
	}

	resp, err := doFetch()

	// Single retry for 429, 5xx, or network errors if context is still active (§9)
	shouldRetry := false
	if err != nil {
		if ctx.Err() == nil {
			shouldRetry = true
		}
	} else if resp.StatusCode == http.StatusTooManyRequests || (resp.StatusCode >= 500 && resp.StatusCode <= 504) {
		shouldRetry = true
	}

	if shouldRetry {
		if resp != nil {
			_ = resp.Body.Close()
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
		resp, err = doFetch()
	}

	if err != nil {
		return nil, fmt.Errorf("http get: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d: %s", resp.StatusCode, resp.Status)
	}

	ct := resp.Header.Get("Content-Type")
	if expect != "html" && strings.Contains(strings.ToLower(ct), "text/html") {
		return nil, fmt.Errorf("wrong-type: received HTML content-type (%s) when expecting %s", ct, expect)
	}

	var reader io.Reader = resp.Body
	ce := strings.ToLower(resp.Header.Get("Content-Encoding"))
	switch ce {
	case "gzip":
		gzReader, err := gzip.NewReader(resp.Body)
		if err != nil {
			return nil, fmt.Errorf("gzip reader: %w", err)
		}
		defer func() { _ = gzReader.Close() }()
		reader = gzReader
	case "deflate":
		reader = flate.NewReader(resp.Body)
	}

	lr := io.LimitReader(reader, MaxBodySize+1)
	body, err := io.ReadAll(lr)
	if err != nil {
		return nil, fmt.Errorf("read body: %w", err)
	}

	if int64(len(body)) > MaxBodySize {
		return nil, ErrTooLarge
	}

	// Verify Content-Length if provided and not compressed
	if ce == "" {
		if clStr := resp.Header.Get("Content-Length"); clStr != "" {
			if expectedCL, err := strconv.ParseInt(clStr, 10, 64); err == nil && expectedCL > 0 {
				if int64(len(body)) != expectedCL {
					return nil, fmt.Errorf("truncated: expected %d bytes, got %d", expectedCL, len(body))
				}
			}
		}
	}

	// Validate UTF-8 strictly for textual rules/subscriptions (Intentional Difference #2)
	if !utf8.Valid(body) {
		return nil, ErrInvalidUTF8
	}

	return body, nil
}
