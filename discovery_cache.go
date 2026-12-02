package main

import (
	"encoding/json"
	"os"
	"sync"
	"time"
)

// ============================================================================
// DISCOVERY CACHE — On-disk cache for server fingerprints
// ============================================================================

const cacheFile = "sip_discovery_cache.json"

type CacheEntry struct {
	Result    DiscoveryResult `json:"result"`
	Timestamp time.Time       `json:"timestamp"`
	TTL       time.Duration   `json:"ttl"`
}

type DiscoveryCache struct {
	entries map[string]CacheEntry
	mu      sync.RWMutex
}

var cache = &DiscoveryCache{
	entries: make(map[string]CacheEntry),
}

func init() {
	cache.load()
}

func (dc *DiscoveryCache) get(key string) (*DiscoveryResult, bool) {
	dc.mu.RLock()
	defer dc.mu.RUnlock()

	entry, ok := dc.entries[key]
	if !ok {
		return nil, false
	}

	if time.Since(entry.Timestamp) > entry.TTL {
		return nil, false
	}

	return &entry.Result, true
}

func (dc *DiscoveryCache) set(key string, result *DiscoveryResult) {
	dc.mu.Lock()
	defer dc.mu.Unlock()

	dc.entries[key] = CacheEntry{
		Result:    *result,
		Timestamp: time.Now(),
		TTL:       1 * time.Hour,
	}

	dc.save()
}

func (dc *DiscoveryCache) load() {
	data, err := os.ReadFile(cacheFile)
	if err != nil {
		return
	}

	dc.mu.Lock()
	defer dc.mu.Unlock()

	_ = json.Unmarshal(data, &dc.entries)
}

func (dc *DiscoveryCache) save() {
	data, err := json.MarshalIndent(dc.entries, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(cacheFile, data, 0644)
}

func (dc *DiscoveryCache) clear() {
	dc.mu.Lock()
	defer dc.mu.Unlock()
	dc.entries = make(map[string]CacheEntry)
	_ = os.Remove(cacheFile)
}
