package fetch

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSafeJoin(t *testing.T) {
	tmpDir := t.TempDir()

	valid, err := SafeJoin(tmpDir, "local/my.list")
	if err != nil {
		t.Fatalf("unexpected error for valid path: %v", err)
	}
	expected := filepath.Join(tmpDir, "local/my.list")
	if valid != expected {
		t.Errorf("expected %q, got %q", expected, valid)
	}

	// Escaping path
	_, err = SafeJoin(tmpDir, "../escape.txt")
	if err == nil {
		t.Fatalf("expected error for escaping path, got nil")
	}

	// Absolute path escaping
	_, err = SafeJoin(tmpDir, "/etc/passwd")
	if err == nil {
		t.Fatalf("expected error for absolute path escaping root, got nil")
	}

	// Symlink escaping out of root
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0644); err != nil {
		t.Fatal(err)
	}

	symlinkPath := filepath.Join(tmpDir, "symlink_escape.txt")
	if err := os.Symlink(outsideFile, symlinkPath); err != nil {
		t.Fatal(err)
	}

	_, err = SafeJoin(tmpDir, "symlink_escape.txt")
	if err == nil {
		t.Fatalf("expected error for symlink escaping root directory, got nil")
	}
}

func TestFileFetcher(t *testing.T) {
	tmpDir := t.TempDir()

	t.Run("TestBOM and CRLF", func(t *testing.T) {
		content := "\xef\xbb\xbfDOMAIN,google.com\r\nDOMAIN-SUFFIX,apple.com\r\n"
		path := filepath.Join(tmpDir, "bom.txt")
		if err := os.WriteFile(path, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}

		res, err := ReadLocalFile(tmpDir, "bom.txt")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		expected := "DOMAIN,google.com\nDOMAIN-SUFFIX,apple.com\n"
		if string(res) != expected {
			t.Errorf("expected %q, got %q", expected, string(res))
		}
	})

	t.Run("TestInvalidUTF8", func(t *testing.T) {
		invalidUTF8 := []byte{0xff, 0xfe, 0xfd}
		path := filepath.Join(tmpDir, "invalid.txt")
		if err := os.WriteFile(path, invalidUTF8, 0644); err != nil {
			t.Fatal(err)
		}

		_, err := ReadLocalFile(tmpDir, "invalid.txt")
		if err == nil {
			t.Fatalf("expected error for invalid UTF-8, got nil")
		}
		if !strings.Contains(err.Error(), "invalid UTF-8") {
			t.Errorf("expected invalid UTF-8 error, got %v", err)
		}
	})

	t.Run("TestMissing", func(t *testing.T) {
		_, err := ReadLocalFile(tmpDir, "nonexistent.txt")
		if err == nil {
			t.Fatalf("expected error for nonexistent file, got nil")
		}
		if !os.IsNotExist(err) && !strings.Contains(err.Error(), "no such file") {
			t.Errorf("expected not exist error, got %v", err)
		}
	})

	t.Run("TestPathEscape", func(t *testing.T) {
		_, err := ReadLocalFile(tmpDir, "../escape.txt")
		if err == nil {
			t.Fatalf("expected error for escaping path, got nil")
		}
	})
}

func TestHTTPFetcher(t *testing.T) {
	t.Run("TestUAOverride", func(t *testing.T) {
		var receivedUA string
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			receivedUA = r.Header.Get("User-Agent")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("ok"))
		}))
		defer ts.Close()

		client := NewHTTPFetcher(5*time.Second, "Default-UA/1.0")

		// With override
		_, err := client.Fetch(context.Background(), ts.URL, "Custom-UA/2.0", "ruleset")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if receivedUA != "Custom-UA/2.0" {
			t.Errorf("expected Custom-UA/2.0, got %q", receivedUA)
		}

		// Without override (uses default)
		_, err = client.Fetch(context.Background(), ts.URL, "", "ruleset")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if receivedUA != "Default-UA/1.0" {
			t.Errorf("expected Default-UA/1.0, got %q", receivedUA)
		}
	})

	t.Run("TestGzip", func(t *testing.T) {
		raw := "DOMAIN,example.com\nDOMAIN,test.com\n"
		var buf bytes.Buffer
		gw := gzip.NewWriter(&buf)
		gw.Write([]byte(raw))
		gw.Close()

		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			w.Write(buf.Bytes())
		}))
		defer ts.Close()

		client := NewHTTPFetcher(5*time.Second, "Test-UA")
		data, err := client.Fetch(context.Background(), ts.URL, "", "ruleset")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if string(data) != raw {
			t.Errorf("expected %q, got %q", raw, string(data))
		}
	})

	t.Run("TestTimeout", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(100 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
		}))
		defer ts.Close()

		client := NewHTTPFetcher(20*time.Millisecond, "Test-UA")
		_, err := client.Fetch(context.Background(), ts.URL, "", "ruleset")
		if err == nil {
			t.Fatalf("expected timeout error, got nil")
		}
	})

	t.Run("TestStatusNot200", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))
		defer ts.Close()

		client := NewHTTPFetcher(5*time.Second, "Test-UA")
		_, err := client.Fetch(context.Background(), ts.URL, "", "ruleset")
		if err == nil {
			t.Fatalf("expected error for status 404, got nil")
		}
		if !strings.Contains(err.Error(), "404") {
			t.Errorf("expected error to contain 404, got %v", err)
		}
	})

	t.Run("TestWrongTypeHTML", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("<html><body>Error</body></html>"))
		}))
		defer ts.Close()

		client := NewHTTPFetcher(5*time.Second, "Test-UA")
		_, err := client.Fetch(context.Background(), ts.URL, "", "ruleset")
		if err == nil {
			t.Fatalf("expected error for HTML response when expect!=html, got nil")
		}
		if !strings.Contains(err.Error(), "wrong-type") {
			t.Errorf("expected wrong-type error, got %v", err)
		}
	})

	t.Run("TestTooLarge", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			// Send slightly more than MaxBodySize (64MB + 1024)
			buf := make([]byte, 1024*1024)
			for i := 0; i < 65; i++ {
				_, _ = w.Write(buf)
			}
		}))
		defer ts.Close()

		client := NewHTTPFetcher(5*time.Second, "Test-UA")
		_, err := client.Fetch(context.Background(), ts.URL, "", "ruleset")
		if err == nil {
			t.Fatalf("expected ErrTooLarge error, got nil")
		}
		if !strings.Contains(err.Error(), "exceeds maximum size limit") {
			t.Errorf("expected size limit error, got %v", err)
		}
	})

	t.Run("TestInvalidUTF8", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte{0xff, 0xfe, 0xfd}) // invalid UTF-8
		}))
		defer ts.Close()

		client := NewHTTPFetcher(5*time.Second, "Test-UA")
		_, err := client.Fetch(context.Background(), ts.URL, "", "ruleset")
		if err == nil {
			t.Fatalf("expected ErrInvalidUTF8 error, got nil")
		}
		if !strings.Contains(err.Error(), "invalid UTF-8") {
			t.Errorf("expected invalid UTF-8 error, got %v", err)
		}
	})

	t.Run("TestRetry429", func(t *testing.T) {
		attempts := 0
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts++
			if attempts == 1 {
				w.WriteHeader(http.StatusTooManyRequests)
				w.Write([]byte("rate limited"))
				return
			}
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("DOMAIN,retry.com\n"))
		}))
		defer ts.Close()

		client := NewHTTPFetcher(5*time.Second, "Test-UA")
		body, err := client.Fetch(context.Background(), ts.URL, "", "ruleset")
		if err != nil {
			t.Fatalf("expected successful fetch after retry, got: %v", err)
		}
		if attempts != 2 {
			t.Errorf("expected 2 attempts, got %d", attempts)
		}
		if string(body) != "DOMAIN,retry.com\n" {
			t.Errorf("unexpected body: %s", string(body))
		}
	})
}
