package publish

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type LastRun struct {
	At         time.Time               `json:"at"`
	DurationMS int64                   `json:"duration_ms"`
	Sources    map[string]SourceStatus `json:"sources"`
	Targets    map[string]TargetStatus `json:"targets"`
}

type SourceStatus struct {
	Status   string `json:"status"`
	Bytes    int    `json:"bytes"`
	SHA256   string `json:"sha256"`
	UA       string `json:"ua"`
	Detected string `json:"detected,omitempty"`
}

type TargetStatus struct {
	Entries int    `json:"entries"`
	SHA256  string `json:"sha256"`
}

type Publisher struct {
	dataDir string
	outDir  string
}

func NewPublisher(dataDir string) *Publisher {
	return &Publisher{
		dataDir: dataDir,
		outDir:  filepath.Join(dataDir, "out"),
	}
}

// WriteFileAtomic writes data to a temporary file, fsyncs it, and renames it to targetPath atomically.
func WriteFileAtomic(targetPath string, data []byte) error {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("mkdir parent %s: %w", dir, err)
	}

	tmpPath := targetPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		return fmt.Errorf("create tmp %s: %w", tmpPath, err)
	}

	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write data to %s: %w", tmpPath, err)
	}

	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("sync file %s: %w", tmpPath, err)
	}

	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close file %s: %w", tmpPath, err)
	}

	if err := os.Rename(tmpPath, targetPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename %s to %s: %w", tmpPath, targetPath, err)
	}

	// Sync parent directory to persist the rename
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}

	return nil
}

// PrepareBuild creates out/.build-<id> directory and returns its full path and id.
func (p *Publisher) PrepareBuild() (string, string, error) {
	if err := os.MkdirAll(p.outDir, 0755); err != nil {
		return "", "", fmt.Errorf("mkdir out dir: %w", err)
	}

	id := time.Now().UTC().Format("20060102T150405.000000000Z")
	buildDir := filepath.Join(p.outDir, ".build-"+id)
	if err := os.MkdirAll(buildDir, 0755); err != nil {
		return "", "", fmt.Errorf("mkdir build dir: %w", err)
	}

	return buildDir, id, nil
}

// AbortBuild deletes the incomplete build directory.
func (p *Publisher) AbortBuild(id string) error {
	buildDir := filepath.Join(p.outDir, ".build-"+id)
	return os.RemoveAll(buildDir)
}

// CommitBuild atomically points current to the new build, updates prev to previous build,
// writes last_run.json, and cleans up older builds.
func (p *Publisher) CommitBuild(id string, meta *LastRun) error {
	newBuildName := ".build-" + id
	currentSymlink := filepath.Join(p.outDir, "current")

	// Read old link
	var oldTarget string
	if target, err := os.Readlink(currentSymlink); err == nil {
		oldTarget = target
	}

	// Step 1: create current.new -> newBuildName
	currentNew := filepath.Join(p.outDir, "current.new")
	_ = os.Remove(currentNew)
	if err := os.Symlink(newBuildName, currentNew); err != nil {
		return fmt.Errorf("symlink current.new: %w", err)
	}

	// Step 2: rename current.new to current (atomic switch)
	if err := os.Rename(currentNew, currentSymlink); err != nil {
		_ = os.Remove(currentNew)
		return fmt.Errorf("rename current.new to current: %w", err)
	}

	// Step 3: if oldTarget was valid, switch prev -> oldTarget
	if oldTarget != "" && oldTarget != newBuildName {
		prevSymlink := filepath.Join(p.outDir, "prev")
		prevNew := filepath.Join(p.outDir, "prev.new")
		_ = os.Remove(prevNew)
		if err := os.Symlink(oldTarget, prevNew); err == nil {
			_ = os.Rename(prevNew, prevSymlink)
		}
	}

	// Step 4: Write last_run.json
	if meta != nil {
		data, err := json.MarshalIndent(meta, "", "  ")
		if err != nil {
			return fmt.Errorf("marshal last_run.json: %w", err)
		}
		if err := WriteFileAtomic(filepath.Join(p.dataDir, "last_run.json"), data); err != nil {
			return fmt.Errorf("write last_run.json: %w", err)
		}
	}

	// Step 5: Clean up old unreferenced builds
	p.cleanOldBuilds(newBuildName, oldTarget)

	return nil
}

func (p *Publisher) cleanOldBuilds(keep1, keep2 string) {
	entries, err := os.ReadDir(p.outDir)
	if err != nil {
		return
	}

	k1 := filepath.Base(keep1)
	k2 := filepath.Base(keep2)

	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".build-") {
			if name != k1 && name != k2 {
				_ = os.RemoveAll(filepath.Join(p.outDir, name))
			}
		}
	}
}
