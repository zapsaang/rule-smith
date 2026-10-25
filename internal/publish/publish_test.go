package publish

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAtomicPublish(t *testing.T) {
	dataDir := t.TempDir()
	outDir := filepath.Join(dataDir, "out")

	publisher := NewPublisher(dataDir)

	t.Run("TestAtomicSwap_FirstRun", func(t *testing.T) {
		buildDir, id, err := publisher.PrepareBuild()
		if err != nil {
			t.Fatalf("prepare build: %v", err)
		}

		// Write a dummy target file
		targetFile := filepath.Join(buildDir, "results/rules/test.list")
		if err := WriteFileAtomic(targetFile, []byte("DOMAIN,google.com\n")); err != nil {
			t.Fatalf("write target file: %v", err)
		}

		meta := &LastRun{
			At:         time.Now().UTC(),
			DurationMS: 120,
			Sources: map[string]SourceStatus{
				"s1": {Status: "ok", Bytes: 100, SHA256: "abc", UA: "default"},
			},
			Targets: map[string]TargetStatus{
				"results/rules/test.list": {Entries: 1, SHA256: "def"},
			},
		}

		if err := publisher.CommitBuild(id, meta); err != nil {
			t.Fatalf("commit build: %v", err)
		}

		// Verify current points to .build-<id>
		currentSymlink := filepath.Join(outDir, "current")
		target, err := os.Readlink(currentSymlink)
		if err != nil {
			t.Fatalf("readlink current: %v", err)
		}
		expectedTarget := ".build-" + id
		if target != expectedTarget {
			t.Errorf("expected current -> %q, got %q", expectedTarget, target)
		}

		// Verify file is readable via current
		content, err := os.ReadFile(filepath.Join(currentSymlink, "results/rules/test.list"))
		if err != nil {
			t.Fatalf("read via current symlink: %v", err)
		}
		if string(content) != "DOMAIN,google.com\n" {
			t.Errorf("unexpected content: %q", string(content))
		}

		// On first run, prev should not exist
		if _, err := os.Lstat(filepath.Join(outDir, "prev")); !os.IsNotExist(err) {
			t.Errorf("expected prev not to exist on first run")
		}
	})

	t.Run("TestPrevRetained_SecondRun", func(t *testing.T) {
		firstBuildTarget, err := os.Readlink(filepath.Join(outDir, "current"))
		if err != nil {
			t.Fatalf("readlink first build: %v", err)
		}

		// Run second build
		buildDir2, id2, err := publisher.PrepareBuild()
		if err != nil {
			t.Fatalf("prepare build 2: %v", err)
		}

		targetFile2 := filepath.Join(buildDir2, "results/rules/test2.list")
		if err := WriteFileAtomic(targetFile2, []byte("DOMAIN,apple.com\n")); err != nil {
			t.Fatalf("write target file 2: %v", err)
		}

		meta2 := &LastRun{
			At:         time.Now().UTC(),
			DurationMS: 150,
			Sources: map[string]SourceStatus{
				"s2": {Status: "ok", Bytes: 200, SHA256: "123", UA: "default"},
			},
			Targets: map[string]TargetStatus{
				"results/rules/test2.list": {Entries: 1, SHA256: "456"},
			},
		}

		if err := publisher.CommitBuild(id2, meta2); err != nil {
			t.Fatalf("commit build 2: %v", err)
		}

		// current should point to id2
		currentSymlink := filepath.Join(outDir, "current")
		newTarget, err := os.Readlink(currentSymlink)
		if err != nil {
			t.Fatalf("readlink current: %v", err)
		}
		if newTarget != ".build-"+id2 {
			t.Errorf("expected current -> .build-%s, got %s", id2, newTarget)
		}

		// prev should point to firstBuildTarget
		prevSymlink := filepath.Join(outDir, "prev")
		prevTarget, err := os.Readlink(prevSymlink)
		if err != nil {
			t.Fatalf("readlink prev: %v", err)
		}
		if prevTarget != firstBuildTarget {
			t.Errorf("expected prev -> %s, got %s", firstBuildTarget, prevTarget)
		}
	})

	t.Run("TestLastRunSchema", func(t *testing.T) {
		lastRunPath := filepath.Join(dataDir, "last_run.json")
		data, err := os.ReadFile(lastRunPath)
		if err != nil {
			t.Fatalf("read last_run.json: %v", err)
		}

		var lr LastRun
		if err := json.Unmarshal(data, &lr); err != nil {
			t.Fatalf("unmarshal last_run.json: %v", err)
		}

		if lr.DurationMS != 150 {
			t.Errorf("expected duration_ms 150, got %d", lr.DurationMS)
		}
		if lr.Sources["s2"].Status != "ok" {
			t.Errorf("expected s2 status ok, got %v", lr.Sources["s2"])
		}
	})

	t.Run("TestCleanOldBuilds", func(t *testing.T) {
		// Run a third build to verify that older builds are cleaned up
		buildDir3, id3, err := publisher.PrepareBuild()
		if err != nil {
			t.Fatalf("prepare build 3: %v", err)
		}

		if err := WriteFileAtomic(filepath.Join(buildDir3, "t.txt"), []byte("third")); err != nil {
			t.Fatal(err)
		}

		if err := publisher.CommitBuild(id3, &LastRun{}); err != nil {
			t.Fatal(err)
		}

		// List directories in out
		entries, err := os.ReadDir(outDir)
		if err != nil {
			t.Fatal(err)
		}

		buildCount := 0
		for _, e := range entries {
			if e.IsDir() && strings.HasPrefix(e.Name(), ".build-") {
				buildCount++
			}
		}

		// Only current and prev should be kept, so maximum 2 .build-* directories
		if buildCount > 2 {
			t.Errorf("expected at most 2 .build-* directories, found %d", buildCount)
		}
	})

	t.Run("TestNoSwitchOnFailure", func(t *testing.T) {
		// Get currently active build target
		currentTargetBefore, err := os.Readlink(filepath.Join(outDir, "current"))
		if err != nil {
			t.Fatalf("readlink current before failed build: %v", err)
		}

		// Start a new build
		abortedBuildDir, abortedID, err := publisher.PrepareBuild()
		if err != nil {
			t.Fatalf("prepare build: %v", err)
		}

		// Write some partial data
		partialFile := filepath.Join(abortedBuildDir, "partial.txt")
		if err := WriteFileAtomic(partialFile, []byte("incomplete data")); err != nil {
			t.Fatal(err)
		}

		// Simulate build failure: abort the build
		if err := publisher.AbortBuild(abortedID); err != nil {
			t.Fatalf("abort build: %v", err)
		}

		// Verify current still points to previous build
		currentTargetAfter, err := os.Readlink(filepath.Join(outDir, "current"))
		if err != nil {
			t.Fatalf("readlink current after abort: %v", err)
		}
		if currentTargetAfter != currentTargetBefore {
			t.Errorf("current symlink changed upon failure: got %s, expected %s", currentTargetAfter, currentTargetBefore)
		}

		// Verify aborted build directory has been cleaned up
		if _, err := os.Stat(abortedBuildDir); !os.IsNotExist(err) {
			t.Errorf("expected aborted build directory to be removed, but it exists: %s", abortedBuildDir)
		}
	})
}
