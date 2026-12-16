package geo

import (
	"log/slog"
	"net"
	"os"
	"runtime"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang"
)

type GeoResolver struct {
	mu     sync.RWMutex
	db     *maxminddb.Reader
	logger *slog.Logger
}

type geoRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
}

// NewGeoResolver creates a GeoResolver. Always returns non-nil.
// If dbPath is empty or cannot be opened, it starts with no DB (can be loaded later via Reload).
func NewGeoResolver(dbPath string, logger *slog.Logger) *GeoResolver {
	g := &GeoResolver{logger: logger}
	if dbPath != "" {
		db, err := maxminddb.Open(dbPath)
		if err != nil {
			logger.Warn("geoip db open failed, geodns disabled", "path", dbPath, "err", err)
		} else {
			g.db = db
			logger.Info("geoip db loaded", "path", dbPath)
		}
	}
	return g
}

// CountryCode returns the ISO country code for the given IP (e.g. "TR", "US", "DE").
func (g *GeoResolver) CountryCode(ip net.IP) string {
	if g == nil {
		return ""
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.db == nil {
		return ""
	}
	var rec geoRecord
	if err := g.db.Lookup(ip, &rec); err != nil {
		return ""
	}
	return rec.Country.ISOCode
}

// Reload loads a new MMDB file, replacing the current one.
func (g *GeoResolver) Reload(dbPath string) error {
	if g == nil || dbPath == "" {
		return nil
	}
	newDB, err := maxminddb.Open(dbPath)
	if err != nil {
		return err
	}
	g.mu.Lock()
	old := g.db
	g.db = newDB
	g.mu.Unlock()
	if old != nil {
		old.Close()
	}
	g.logger.Info("geoip db reloaded", "path", dbPath)
	return nil
}

// Install atomically replaces the database at destPath with the file at
// newPath and loads it. The currently loaded database is closed first because
// Windows does not allow replacing a memory-mapped file.
func (g *GeoResolver) Install(newPath, destPath string) error {
	if g == nil {
		return os.Rename(newPath, destPath)
	}
	// Validate the new file before touching the active database.
	probe, err := maxminddb.Open(newPath)
	if err != nil {
		os.Remove(newPath)
		return err
	}
	probe.Close()

	g.mu.Lock()
	defer g.mu.Unlock()
	if g.db != nil {
		g.db.Close()
		g.db = nil
	}
	var renameErr error
	for i := 0; i < 10; i++ {
		if renameErr = os.Rename(newPath, destPath); renameErr == nil {
			break
		}
		if runtime.GOOS != "windows" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if renameErr != nil {
		os.Remove(newPath)
	}
	db, err := maxminddb.Open(destPath)
	if err != nil {
		return err
	}
	g.db = db
	if renameErr != nil {
		return renameErr
	}
	g.logger.Info("geoip db installed", "path", destPath)
	return nil
}

func (g *GeoResolver) Close() {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.db != nil {
		g.db.Close()
		g.db = nil
	}
}

func (g *GeoResolver) Enabled() bool {
	if g == nil {
		return false
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.db != nil
}
