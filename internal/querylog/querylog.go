package querylog

import (
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type Entry struct {
	Timestamp   time.Time `json:"timestamp"`
	ClientIP    string    `json:"client_ip"`
	Domain      string    `json:"domain"`
	Type        string    `json:"type"`
	Rcode       string    `json:"rcode"`
	AnswerCount int       `json:"answer_count"`
	DurationMs  float64   `json:"duration_ms"`
	Zone        string    `json:"zone"`
	Blocked     bool      `json:"blocked,omitempty"`
	ProfileID   string    `json:"profile_id,omitempty"`
}

type ZoneStats struct {
	Zone       string `json:"zone"`
	QueryCount int64  `json:"query_count"`
}

// SlowQueryThreshold is the duration above which a query is considered "slow".
const SlowQueryThreshold = 500 * time.Millisecond

type Logger struct {
	mu      sync.RWMutex
	entries []Entry
	cap     int
	head    int
	count   int

	// Slow query ring buffer (last 100 slow queries)
	slowMu      sync.RWMutex
	slowEntries []Entry
	slowHead    int
	slowCount   int

	totalQueries   atomic.Int64
	blockedQueries atomic.Int64
	slowQueries    atomic.Int64
	zoneCounters   sync.Map // zone -> *atomic.Int64
	typeCounters   sync.Map // type -> *atomic.Int64
	rcodeCounters  sync.Map // rcode -> *atomic.Int64

	fileLogger *FileLogger

	// Hourly counters: [24]atomic.Int64 indexed by hour (0-23)
	hourlyCounts [24]atomic.Int64
	hourlyDate   atomic.Int64 // day-of-year to detect day change
}

func New(capacity int) *Logger {
	if capacity < 1 {
		capacity = 1000
	}
	return &Logger{
		entries:     make([]Entry, capacity),
		cap:         capacity,
		slowEntries: make([]Entry, 100),
	}
}

// NewWithFile creates a Logger with both in-memory ring buffer and daily file logging.
// On startup, it warms up in-memory counters and ring buffer from today's log file.
func NewWithFile(capacity int, logDir string) *Logger {
	l := New(capacity)
	if logDir != "" {
		fl, err := NewFileLogger(logDir)
		if err == nil {
			l.fileLogger = fl
			l.warmup(fl)
		}
	}
	return l
}

// warmup loads today's entries from the file log into the in-memory ring buffer and counters.
func (l *Logger) warmup(fl *FileLogger) {
	now := time.Now()
	today := now.Format("2006-01-02")
	l.hourlyDate.Store(int64(now.YearDay()))
	_ = fl.ScanDay(today, func(e Entry) {
		// ring buffer keeps the newest l.cap entries
		l.entries[l.head] = e
		l.head = (l.head + 1) % l.cap
		if l.count < l.cap {
			l.count++
		}
		l.totalQueries.Add(1)
		if e.Blocked {
			l.blockedQueries.Add(1)
		}
		if e.DurationMs >= float64(SlowQueryThreshold/time.Millisecond) {
			l.slowQueries.Add(1)
		}
		incMap(&l.zoneCounters, e.Zone)
		incMap(&l.typeCounters, e.Type)
		incMap(&l.rcodeCounters, e.Rcode)
		if e.Timestamp.Format("2006-01-02") == today {
			l.hourlyCounts[e.Timestamp.Hour()].Add(1)
		}
	})
}

// FileLog returns the file logger (for history API).
func (l *Logger) FileLog() *FileLogger {
	return l.fileLogger
}

// Close cleans up resources.
func (l *Logger) Close() {
	if l.fileLogger != nil {
		l.fileLogger.Close()
	}
}

func (l *Logger) Add(e Entry) {
	l.mu.Lock()
	l.entries[l.head] = e
	l.head = (l.head + 1) % l.cap
	if l.count < l.cap {
		l.count++
	}
	l.mu.Unlock()

	l.totalQueries.Add(1)
	if e.Blocked {
		l.blockedQueries.Add(1)
	}
	// Slow query tracking
	if e.DurationMs >= float64(SlowQueryThreshold/time.Millisecond) {
		l.slowQueries.Add(1)
		l.slowMu.Lock()
		l.slowEntries[l.slowHead] = e
		l.slowHead = (l.slowHead + 1) % len(l.slowEntries)
		if l.slowCount < len(l.slowEntries) {
			l.slowCount++
		}
		l.slowMu.Unlock()
	}
	incMap(&l.zoneCounters, e.Zone)
	incMap(&l.typeCounters, e.Type)
	incMap(&l.rcodeCounters, e.Rcode)

	// Hourly tracking
	now := time.Now()
	day := int64(now.YearDay())
	if l.hourlyDate.Load() != day {
		// New day: reset hourly counters
		for i := range l.hourlyCounts {
			l.hourlyCounts[i].Store(0)
		}
		l.hourlyDate.Store(day)
	}
	l.hourlyCounts[now.Hour()].Add(1)

	// Write to daily log file
	if l.fileLogger != nil {
		l.fileLogger.Log(e)
	}
}

func (l *Logger) Recent(limit int) []Entry {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if limit <= 0 || limit > l.count {
		limit = l.count
	}
	out := make([]Entry, limit)
	for i := 0; i < limit; i++ {
		idx := (l.head - 1 - i + l.cap) % l.cap
		out[i] = l.entries[idx]
	}
	return out
}

func (l *Logger) TotalQueries() int64 {
	return l.totalQueries.Load()
}

func (l *Logger) BlockedQueries() int64 {
	return l.blockedQueries.Load()
}

func (l *Logger) SlowQueries() int64 {
	return l.slowQueries.Load()
}

func (l *Logger) SlowRecent(limit int) []Entry {
	l.slowMu.RLock()
	defer l.slowMu.RUnlock()
	if limit <= 0 || limit > l.slowCount {
		limit = l.slowCount
	}
	out := make([]Entry, limit)
	for i := 0; i < limit; i++ {
		idx := (l.slowHead - 1 - i + len(l.slowEntries)) % len(l.slowEntries)
		out[i] = l.slowEntries[idx]
	}
	return out
}

// ZoneStats returns per-zone query counters, busiest zone first.
func (l *Logger) ZoneStats() []ZoneStats {
	out := []ZoneStats{}
	l.zoneCounters.Range(func(key, val any) bool {
		out = append(out, ZoneStats{
			Zone:       key.(string),
			QueryCount: val.(*atomic.Int64).Load(),
		})
		return true
	})
	sort.Slice(out, func(i, j int) bool {
		if out[i].QueryCount != out[j].QueryCount {
			return out[i].QueryCount > out[j].QueryCount
		}
		return out[i].Zone < out[j].Zone
	})
	return out
}

func (l *Logger) TypeDistribution() map[string]int64 {
	out := make(map[string]int64)
	l.typeCounters.Range(func(key, val any) bool {
		out[key.(string)] = val.(*atomic.Int64).Load()
		return true
	})
	return out
}

func (l *Logger) RcodeDistribution() map[string]int64 {
	out := make(map[string]int64)
	l.rcodeCounters.Range(func(key, val any) bool {
		out[key.(string)] = val.(*atomic.Int64).Load()
		return true
	})
	return out
}

// HourlyStats returns query counts for each hour of the current day.
func (l *Logger) HourlyStats() map[string]int64 {
	out := make(map[string]int64, 24)
	for i := 0; i < 24; i++ {
		label := time.Date(0, 1, 1, i, 0, 0, 0, time.UTC).Format("15:00")
		out[label] = l.hourlyCounts[i].Load()
	}
	return out
}

func incMap(m *sync.Map, key string) {
	if key == "" {
		key = "unknown"
	}
	v, _ := m.LoadOrStore(key, &atomic.Int64{})
	v.(*atomic.Int64).Add(1)
}
