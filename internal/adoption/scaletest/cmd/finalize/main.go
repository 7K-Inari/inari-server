package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/7K-Inari/inari-server/internal/adoption/scaletest"
)

func main() {
	evidence := flag.String("evidence", "", "path to run.json")
	cleanup := flag.String("cleanup", "", "path to cleanup.json")
	stats := flag.String("stats", "", "path to docker-stats.jsonl")
	flag.Parse()
	if *evidence == "" || *cleanup == "" || *stats == "" {
		fmt.Fprintln(os.Stderr, "evidence, cleanup, and stats paths are required")
		os.Exit(2)
	}
	if err := scaletest.FinalizeEvidence(*evidence, *cleanup, *stats); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	result, err := scaletest.ReadEvidence(*evidence)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("adoption scale status=%s profile=%s evidence=%s\n", result.Run.Status, result.Run.Profile, *evidence)
	if result.Run.Status != "PASS" {
		os.Exit(1)
	}
}
