package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================================
// WEB UI SERVER
// ============================================================================

func startWebUI(port string) {
	// Serve static files
	http.HandleFunc("/", serveIndex)
	http.HandleFunc("/app.js", serveAppJS)
	http.HandleFunc("/style.css", serveStyleCSS)

	// API endpoints
	http.HandleFunc("/api/start", handleStart)
	http.HandleFunc("/api/stop", handleStop)
	http.HandleFunc("/api/stats", handleStats)
	http.HandleFunc("/api/config", handleConfig)
	http.HandleFunc("/api/targets", handleTargetsContent)
	http.HandleFunc("/api/results", handleResults)
	http.HandleFunc("/api/report/html", handleReportHTML)
	http.HandleFunc("/api/report/json", handleReportJSON)

	// SSE endpoint
	http.HandleFunc("/api/events", handleSSE)

	fmt.Printf("[*] WebUI started at http://localhost:%s\n", port)

	if err := http.ListenAndServe(":"+port, nil); err != nil {
		log.Fatalf("WebUI failed: %v", err)
	}
}

// --- Static file handlers ---

func serveIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, indexHTML)
}

func serveAppJS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	fmt.Fprint(w, appJS)
}

func serveStyleCSS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	fmt.Fprint(w, styleCSS)
}

// --- API handlers ---

var (
	scanRunning bool
	scanMu      sync.Mutex
	stopCh      chan struct{}
)

func handleStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "Method not allowed", 405)
		return
	}

	scanMu.Lock()
	if scanRunning {
		scanMu.Unlock()
		jsonResp(w, map[string]string{"status": "already_running"})
		return
	}
	scanRunning = true
	stopCh = make(chan struct{}) // safe: only created when not running
	scanMu.Unlock()

	// Parse form data
	_ = r.ParseForm()

	cfg := getConfig()
	if v := r.FormValue("targets"); v != "" {
		_ = os.WriteFile("targets_web.txt", []byte(v), 0644)
		cfg.TargetsFile = "targets_web.txt"
	}
	if v := r.FormValue("ext_from"); v != "" {
		cfg.ExtRangeFrom, _ = strconv.Atoi(v)
	}
	if v := r.FormValue("ext_to"); v != "" {
		cfg.ExtRangeTo, _ = strconv.Atoi(v)
	}
	if v := r.FormValue("transport"); v != "" {
		cfg.Transport = strings.ToLower(v)
	}
	if v := r.FormValue("mode"); v != "" {
		cfg.Mode = v
	}
	if v := r.FormValue("test_call"); v != "" {
		cfg.TestCallNumber = v
	}
	if v := r.FormValue("threads"); v != "" {
		cfg.Threads, _ = strconv.Atoi(v)
	}
	if v := r.FormValue("wordlist"); v != "" {
		cfg.WordlistFile = v
	}

	setConfig(cfg)

	// Reset stats
	atomic.StoreInt64(&stats.extensionsFound, 0)
	atomic.StoreInt64(&stats.registered, 0)
	atomic.StoreInt64(&stats.callsSuccessful, 0)
	atomic.StoreInt64(&stats.vulnsFound, 0)
	atomic.StoreInt64(&stats.totalTargets, 0)
	atomic.StoreInt64(&stats.processedTargets, 0)

	go func() {
		startTime := time.Now()
		var allResults []*AuditResult
		var resultsMu sync.Mutex

		defer func() {
			endTime := time.Now()
			// Generate reports
			generateJSONReport(allResults, startTime, endTime, getConfig())
			generateHTMLReport(allResults, startTime, endTime)

			scanMu.Lock()
			scanRunning = false
			scanMu.Unlock()
			emitSSE("complete", "[*] Scan complete — reports generated (report.html, report.json)")
		}()

		targets, err := parseTargets(cfg.TargetsFile)
		if err != nil {
			emitSSE("error", fmt.Sprintf("[!] Error loading targets: %s", err))
			return
		}

		atomic.StoreInt64(&stats.totalTargets, int64(len(targets)))
		emitSSE("info", fmt.Sprintf("[*] Loaded %d targets", len(targets)))

		targetCh := make(chan Target, len(targets))
		var wg sync.WaitGroup

		workers := cfg.Threads
		if workers == 0 {
			workers = 10
		}

		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stopCh:
						return
					case t, ok := <-targetCh:
						if !ok {
							return
						}
						r := auditTarget(t)
						if r != nil && r.Discovery != nil {
							resultsMu.Lock()
							allResults = append(allResults, r)
							resultsMu.Unlock()
						}
					}
				}
			}()
		}

		for _, t := range targets {
			select {
			case <-stopCh:
				close(targetCh)
				wg.Wait()
				return
			case targetCh <- t:
			}
		}
		close(targetCh)
		wg.Wait()
	}()

	jsonResp(w, map[string]string{"status": "started"})
}

func handleStop(w http.ResponseWriter, r *http.Request) {
	scanMu.Lock()
	defer scanMu.Unlock()

	if scanRunning {
		close(stopCh)
		scanRunning = false
		jsonResp(w, map[string]string{"status": "stopped"})
	} else {
		jsonResp(w, map[string]string{"status": "not_running"})
	}
}

func handleStats(w http.ResponseWriter, r *http.Request) {
	scanMu.Lock()
	running := scanRunning
	scanMu.Unlock()

	jsonResp(w, map[string]interface{}{
		"running":           running,
		"extensions_found":  atomic.LoadInt64(&stats.extensionsFound),
		"registered":        atomic.LoadInt64(&stats.registered),
		"calls_successful":  atomic.LoadInt64(&stats.callsSuccessful),
		"vulns_found":       atomic.LoadInt64(&stats.vulnsFound),
		"total_targets":     atomic.LoadInt64(&stats.totalTargets),
		"processed_targets": atomic.LoadInt64(&stats.processedTargets),
	})
}

func handleTargetsContent(w http.ResponseWriter, r *http.Request) {
	cfg := getConfig()
	filename := cfg.TargetsFile
	if filename == "" {
		filename = "targets.txt"
	}
	data, err := os.ReadFile(filename)
	if err != nil {
		jsonResp(w, map[string]string{"content": ""})
		return
	}
	jsonResp(w, map[string]string{"content": string(data)})
}

func handleConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		jsonResp(w, getConfig())
		return
	}
	if r.Method == "POST" {
		var cfg Config
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		setConfig(cfg)
		data, _ := json.MarshalIndent(cfg, "", "  ")
		_ = os.WriteFile("config.json", data, 0644)
		jsonResp(w, map[string]string{"status": "saved"})
		return
	}
	http.Error(w, "Method not allowed", 405)
}

func handleResults(w http.ResponseWriter, r *http.Request) {
	results := make(map[string]interface{})

	// Read output files
	if data, err := os.ReadFile("registered_sessions.txt"); err == nil {
		results["sessions"] = strings.Split(strings.TrimSpace(string(data)), "\n")
	}
	if data, err := os.ReadFile("enumerated_extensions.txt"); err == nil {
		results["extensions"] = strings.Split(strings.TrimSpace(string(data)), "\n")
	}
	if data, err := os.ReadFile("vulnerabilities.txt"); err == nil {
		results["vulnerabilities"] = strings.Split(strings.TrimSpace(string(data)), "\n")
	}
	if data, err := os.ReadFile("call_results.txt"); err == nil {
		results["calls"] = strings.Split(strings.TrimSpace(string(data)), "\n")
	}

	jsonResp(w, results)
}

// --- SSE handler (multi-client via broadcaster) ---

func handleSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "SSE not supported", 500)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("Access-Control-Allow-Origin", "*")

	ch := sseBroadcaster.Subscribe()
	defer sseBroadcaster.Unsubscribe(ch)

	ctx := r.Context()

	for {
		select {
		case <-ctx.Done():
			return
		case event, ok := <-ch:
			if !ok {
				return
			}
			data, _ := json.Marshal(event)
			fmt.Fprintf(w, "data: %s\n\n", data)
			flusher.Flush()
		}
	}
}

func handleReportHTML(w http.ResponseWriter, r *http.Request) {
	data, err := os.ReadFile("report.html")
	if err != nil {
		http.Error(w, "Report not generated yet. Run a scan first.", 404)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", "inline; filename=sipceo_report.html")
	w.Write(data)
}

func handleReportJSON(w http.ResponseWriter, r *http.Request) {
	data, err := os.ReadFile("report.json")
	if err != nil {
		http.Error(w, "Report not generated yet. Run a scan first.", 404)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=sipceo_report.json")
	w.Write(data)
}

func jsonResp(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	_ = json.NewEncoder(w).Encode(data)
}
