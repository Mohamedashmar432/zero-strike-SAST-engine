package cache

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/Mohamedashmar432/zero-strike-SAST-engine/internal/xfile"
)

// SummaryCache stores per-file cross-file facts keyed by the file's content
// hash. Facts depend on the file bytes, the schema version and the engine
// revision; the latter two are covered by Meta. Any error means recompute.
type SummaryCache interface {
	Get(contentHash string) (*xfile.FileFacts, bool)
	Put(contentHash string, f *xfile.FileFacts) error
}

// NoopSummaryCache never stores anything (--no-cache).
type NoopSummaryCache struct{}

var _ SummaryCache = NoopSummaryCache{}

func (NoopSummaryCache) Get(string) (*xfile.FileFacts, bool) { return nil, false }
func (NoopSummaryCache) Put(string, *xfile.FileFacts) error  { return nil }

// DiskSummaryCache keeps one JSON file per content hash at
// <root>/<hash[:2]>/<hash>.json.
type DiskSummaryCache struct{ root string }

var _ SummaryCache = (*DiskSummaryCache)(nil)

// NewDiskSummaryCache creates root (if needed) and returns the cache.
func NewDiskSummaryCache(root string) (*DiskSummaryCache, error) {
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, err
	}
	return &DiskSummaryCache{root: root}, nil
}

func (c *DiskSummaryCache) pathFor(hash string) (string, bool) {
	if len(hash) < 3 {
		return "", false
	}
	return filepath.Join(c.root, hash[:2], hash+".json"), true
}

// Get returns the cached facts, or false on any miss, read or parse error.
func (c *DiskSummaryCache) Get(contentHash string) (*xfile.FileFacts, bool) {
	p, ok := c.pathFor(contentHash)
	if !ok {
		return nil, false
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, false
	}
	var f xfile.FileFacts
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, false
	}
	f.Finalize() // Digest is not serialized
	return &f, true
}

// Put stores f atomically.
func (c *DiskSummaryCache) Put(contentHash string, f *xfile.FileFacts) error {
	p, ok := c.pathFor(contentHash)
	if !ok || f == nil {
		return nil
	}
	data, err := json.Marshal(f)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return atomicWriteFile(p, data)
}
