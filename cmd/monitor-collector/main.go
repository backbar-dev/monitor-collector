// Command monitor-collector measures the host, reads the scaffold's evidence
// files, and publishes one sanitised, bounded snapshot for Monitor. It runs
// once and exits; a systemd timer runs it on a schedule.
//
//	monitor-collector -config /etc/backbar-monitor/collector.json
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/backbar-dev/monitor-collector/internal/collect"
	"github.com/backbar-dev/monitor-collector/internal/config"
)

func main() {
	path := flag.String("config", "/etc/backbar-monitor/collector.json", "the collector's settings")
	version := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *version {
		fmt.Println(collect.Name, collect.Version)
		return
	}
	cfg, err := config.Load(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "monitor-collector:", err)
		os.Exit(2)
	}
	out, err := collect.Run(cfg, collect.Options{})
	if err != nil {
		// The previous snapshot stays published.
		fmt.Fprintln(os.Stderr, "monitor-collector: nothing published:", err)
		os.Exit(1)
	}
	fmt.Println("monitor-collector: published", out)
}
