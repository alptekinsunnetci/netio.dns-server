package watch

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
)

type ZoneReloader interface {
	OnZoneUpdated(path string)
	OnZoneRemoved(zone string)
}

// debounce is how long a zone file has to be quiet before it is reloaded.
const debounce = 250 * time.Millisecond

// WatchDir watches dir for *.dns changes and calls r after a short quiet
// period. The decision between "updated" and "removed" is made from the file
// state at that moment, so atomic replace (write temp + rename) - which some
// platforms report as remove+create - never unloads a zone.
func WatchDir(ctx context.Context, dir string, r ZoneReloader) error {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	defer w.Close()
	if err := w.Add(dir); err != nil {
		return err
	}

	var mu sync.Mutex
	timers := map[string]*time.Timer{}
	fire := func(path string) {
		mu.Lock()
		delete(timers, path)
		mu.Unlock()
		if ctx.Err() != nil {
			return
		}
		if _, err := os.Stat(path); err == nil {
			r.OnZoneUpdated(path)
			return
		}
		base := strings.ToLower(filepath.Base(path))
		r.OnZoneRemoved(strings.TrimSuffix(base, ".dns"))
	}

	for {
		select {
		case <-ctx.Done():
			mu.Lock()
			for _, t := range timers {
				t.Stop()
			}
			mu.Unlock()
			return nil
		case ev, ok := <-w.Events:
			if !ok {
				return nil
			}
			if !strings.HasSuffix(strings.ToLower(ev.Name), ".dns") || ev.Op == fsnotify.Chmod {
				continue
			}
			path := ev.Name
			mu.Lock()
			if t, exists := timers[path]; exists {
				t.Reset(debounce)
			} else {
				timers[path] = time.AfterFunc(debounce, func() { fire(path) })
			}
			mu.Unlock()
		case _, ok := <-w.Errors:
			if !ok {
				return nil
			}
		}
	}
}
