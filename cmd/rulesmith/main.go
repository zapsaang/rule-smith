package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/zapsaang/rule-smith/internal/config"
	"github.com/zapsaang/rule-smith/internal/engine"
)

var (
	version = "dev"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	command := os.Args[1]
	switch command {
	case "build":
		runBuild(os.Args[2:])
	case "run":
		runDaemon(os.Args[2:])
	case "check":
		runCheck(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("RuleSmith %s\n", version)
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", command)
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `RuleSmith - Network Rule Integration and Subscription Forwarding Tool

Usage:
  rulesmith build [--config=PATH] [--force=SOURCE_ID]
  rulesmith run   [--config=PATH]
  rulesmith check [--config=PATH]
  rulesmith version

Commands:
  build    Execute a single build and exit
  run      Run in background loop with periodic interval
  check    Validate configuration syntax and local files
  version  Display version info
`)
}

func setupLogger(logLevel string) {
	var level slog.Level
	switch strings.ToLower(logLevel) {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}

	opts := &slog.HandlerOptions{
		Level: level,
	}
	logger := slog.New(slog.NewTextHandler(os.Stdout, opts))
	slog.SetDefault(logger)
}

func loadConfigOrExit(configPath string) *config.Config {
	if configPath == "" {
		// Default search paths: rulesmith.toml or /data/rulesmith.toml
		if _, err := os.Stat("rulesmith.toml"); err == nil {
			configPath = "rulesmith.toml"
		} else if _, err := os.Stat("/data/rulesmith.toml"); err == nil {
			configPath = "/data/rulesmith.toml"
		} else {
			fmt.Fprintf(os.Stderr, "Error: config file not found (tried ./rulesmith.toml and /data/rulesmith.toml). Use --config=PATH\n")
			os.Exit(1)
		}
	}

	cfg, err := config.LoadFile(configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading configuration from %s: %v\n", configPath, err)
		os.Exit(1)
	}

	setupLogger(cfg.General.LogLevel)
	return cfg
}

type forceFlag struct {
	target string
}

func (f *forceFlag) String() string {
	return f.target
}

func (f *forceFlag) Set(s string) error {
	f.target = s
	return nil
}

func (f *forceFlag) IsBoolFlag() bool {
	return true
}

func runBuild(args []string) {
	fs := flag.NewFlagSet("build", flag.ExitOnError)
	configPath := fs.String("config", "", "Path to rulesmith.toml")
	var force forceFlag
	fs.Var(&force, "force", "Force bypass volume guardrail for a specific source ID (or all sources)")
	_ = fs.Parse(args)

	cfg := loadConfigOrExit(*configPath)
	eng := engine.NewEngine(cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigChan
		slog.Warn("build interrupted by signal")
		cancel()
	}()

	meta, err := eng.Build(ctx, force.target)
	if err != nil {
		slog.Error("build failed", "error", err)
		os.Exit(1)
	}

	fmt.Printf("Build completed successfully in %d ms (%d targets updated)\n", meta.DurationMS, len(meta.Targets))
}

func runDaemon(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	configPath := fs.String("config", "", "Path to rulesmith.toml")
	_ = fs.Parse(args)

	cfg := loadConfigOrExit(*configPath)
	eng := engine.NewEngine(cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)

	slog.Info("starting RuleSmith daemon", "interval", cfg.General.Interval)

	// Execute initial run immediately
	if _, err := eng.Build(ctx, ""); err != nil {
		slog.Error("initial build cycle failed", "error", err)
	}

	ticker := time.NewTicker(cfg.General.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-sigChan:
			slog.Info("received shutdown signal, exiting cleanly")
			return
		case <-ticker.C:
			slog.Info("triggering scheduled build cycle")
			if _, err := eng.Build(ctx, ""); err != nil {
				slog.Error("scheduled build cycle failed", "error", err)
			}
		}
	}
}

func runCheck(args []string) {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	configPath := fs.String("config", "", "Path to rulesmith.toml")
	_ = fs.Parse(args)

	cfg := loadConfigOrExit(*configPath)

	if err := cfg.CheckLocalFiles(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: local file check failed: %v\n", err)
		os.Exit(1)
	}

	localCount := 0
	for _, s := range cfg.Sources {
		if s.File != "" {
			localCount++
		}
	}

	fmt.Printf("Configuration and local files valid: %d sources (%d local), %d targets\n", len(cfg.Sources), localCount, len(cfg.Targets))
}
