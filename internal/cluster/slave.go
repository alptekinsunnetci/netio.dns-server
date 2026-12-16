package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type ZoneSyncer interface {
	SyncZone(zf []byte) error // accepts raw zone file JSON
	RemoveZone(zoneFQDN string)
	GetSerials() []ZoneSerial
}

type SlaveWorker struct {
	Config Config
	Logger *slog.Logger
	Syncer ZoneSyncer
	client *http.Client

	mu         sync.Mutex
	lastSync   time.Time
	status     string
	registered time.Time

	syncMu  sync.Mutex // serialises full syncs
	pending chan struct{}
}

func NewSlaveWorker(cfg Config, logger *slog.Logger, syncer ZoneSyncer) *SlaveWorker {
	return &SlaveWorker{
		Config:  cfg,
		Logger:  logger,
		Syncer:  syncer,
		client:  &http.Client{Timeout: 30 * time.Second},
		status:  "initializing",
		pending: make(chan struct{}, 1),
	}
}

func (w *SlaveWorker) masterURL(path string) string {
	return strings.TrimRight(w.Config.MasterURL, "/") + path
}

func (w *SlaveWorker) Run(ctx context.Context) {
	// Register with master and do an initial full sync
	w.register()
	w.fullSync()

	ticker := time.NewTicker(w.Config.SyncInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-w.pending:
		}
		// Re-register regularly: it doubles as a heartbeat and recovers from
		// a master restart (the master keeps its slave list in memory).
		w.mu.Lock()
		stale := time.Since(w.registered) > 5*time.Minute
		w.mu.Unlock()
		if stale {
			w.register()
		}
		w.fullSync()
	}
}

// OnNotify is called when master sends a notification about a zone change.
// The sync runs on the worker goroutine; bursts of notifications coalesce.
func (w *SlaveWorker) OnNotify() {
	select {
	case w.pending <- struct{}{}:
	default:
	}
}

func (w *SlaveWorker) Status() (string, time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.status, w.lastSync
}

func (w *SlaveWorker) register() {
	body, _ := json.Marshal(map[string]string{
		"node_id": w.Config.NodeID,
		"url":     w.Config.AdvertiseURL,
		"port":    w.Config.AdvertisePort,
	})
	req, err := http.NewRequest("POST", w.masterURL("/api/sync/register"), bytes.NewReader(body))
	if err != nil {
		w.Logger.Warn("slave register failed", "err", err)
		return
	}
	req.Header.Set("X-Sync-Key", generateHMAC(w.Config.SyncKey))
	req.Header.Set("Content-Type", "application/json")
	resp, err := w.client.Do(req)
	if err != nil {
		w.Logger.Warn("slave register failed", "err", err)
		return
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		w.Logger.Warn("slave register rejected", "status", resp.StatusCode)
		return
	}
	w.mu.Lock()
	first := w.registered.IsZero()
	w.registered = time.Now()
	w.mu.Unlock()
	if first {
		w.Logger.Info("registered with master", "master", w.Config.MasterURL)
	}
}

func (w *SlaveWorker) fullSync() {
	w.syncMu.Lock()
	defer w.syncMu.Unlock()

	w.mu.Lock()
	w.status = "syncing"
	w.mu.Unlock()

	// Get zone list from master
	masterZones, err := w.fetchZoneList()
	if err != nil {
		w.Logger.Warn("sync: fetch zone list failed", "err", err)
		w.mu.Lock()
		w.status = "error: " + err.Error()
		w.mu.Unlock()
		return
	}

	// Get local serials
	localSerials := make(map[string]uint32)
	for _, zs := range w.Syncer.GetSerials() {
		localSerials[zs.Zone] = zs.Serial
	}

	// Sync zones whose serial differs from the master (the master is the
	// source of truth, also after a restore to an older serial)
	synced := 0
	failed := 0
	for _, mz := range masterZones {
		localSerial, exists := localSerials[mz.Zone]
		if !exists || mz.Serial != localSerial {
			if err := w.syncZone(mz.Zone); err != nil {
				w.Logger.Warn("sync zone failed", "zone", mz.Zone, "err", err)
				failed++
				continue
			}
			synced++
		}
		delete(localSerials, mz.Zone)
	}

	// Remove zones that no longer exist on master
	for zoneFQDN := range localSerials {
		w.Syncer.RemoveZone(zoneFQDN)
		w.Logger.Info("removed zone not on master", "zone", zoneFQDN)
	}

	w.mu.Lock()
	w.lastSync = time.Now()
	w.status = fmt.Sprintf("ok (synced %d zones)", synced)
	if failed > 0 {
		w.status = fmt.Sprintf("partial (synced %d, failed %d)", synced, failed)
	}
	w.mu.Unlock()

	if synced > 0 {
		w.Logger.Info("sync completed", "synced", synced)
	}
}

func (w *SlaveWorker) fetchZoneList() ([]ZoneSerial, error) {
	req, err := http.NewRequest("GET", w.masterURL("/api/sync/zones"), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Sync-Key", generateHMAC(w.Config.SyncKey))

	resp, err := w.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("master returned %d", resp.StatusCode)
	}

	var zones []ZoneSerial
	if err := json.NewDecoder(resp.Body).Decode(&zones); err != nil {
		return nil, err
	}
	return zones, nil
}

func (w *SlaveWorker) syncZone(zoneFQDN string) error {
	req, err := http.NewRequest("GET", w.masterURL("/api/sync/zones/"+url.PathEscape(zoneFQDN)), nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Sync-Key", generateHMAC(w.Config.SyncKey))

	resp, err := w.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return fmt.Errorf("master returned %d for zone %s", resp.StatusCode, zoneFQDN)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}

	return w.Syncer.SyncZone(body)
}
