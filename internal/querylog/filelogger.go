package querylog

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

var dayRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// ValidDay reports whether s is a YYYY-MM-DD date (as used for log file names).
func ValidDay(s string) bool {
	if !dayRe.MatchString(s) {
		return false
	}
	_, err := time.Parse("2006-01-02", s)
	return err == nil
}

// FileLogger writes query log entries to daily files (one file per day).
type FileLogger struct {
	mu      sync.Mutex
	logDir  string
	curDate string
	curFile *os.File
	writer  *bufio.Writer
	dirty   bool
	stop    chan struct{}
	once    sync.Once
}

// NewFileLogger creates a file logger that writes to logDir/YYYY-MM-DD.log files.
func NewFileLogger(logDir string) (*FileLogger, error) {
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		return nil, err
	}
	f := &FileLogger{logDir: logDir, stop: make(chan struct{})}
	go f.flushLoop()
	return f, nil
}

// flushLoop flushes buffered entries once a second so that the DNS hot path
// never waits for a disk write.
func (f *FileLogger) flushLoop() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			f.mu.Lock()
			if f.dirty && f.writer != nil {
				_ = f.writer.Flush()
				f.dirty = false
			}
			f.mu.Unlock()
		case <-f.stop:
			return
		}
	}
}

// Log writes an entry to the current day's log file.
func (f *FileLogger) Log(e Entry) {
	date := e.Timestamp.Format("2006-01-02")
	data, err := json.Marshal(e)
	if err != nil {
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if date != f.curDate {
		f.rotate(date)
	}
	if f.writer == nil {
		return
	}
	f.writer.Write(data)
	f.writer.WriteByte('\n')
	f.dirty = true
}

func (f *FileLogger) rotate(date string) {
	if f.curFile != nil {
		f.writer.Flush()
		f.curFile.Close()
	}
	path := filepath.Join(f.logDir, date+".log")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		f.curFile = nil
		f.writer = nil
		f.curDate = ""
		return
	}
	f.curFile = file
	f.writer = bufio.NewWriterSize(file, 64<<10)
	f.curDate = date
}

// flushIfCurrent makes sure buffered entries of the given day are on disk
// before the file is read.
func (f *FileLogger) flushIfCurrent(date string) {
	f.mu.Lock()
	if f.curDate == date && f.writer != nil && f.dirty {
		_ = f.writer.Flush()
		f.dirty = false
	}
	f.mu.Unlock()
}

// ListDays returns sorted list of dates that have log files (newest first).
func (f *FileLogger) ListDays() []string {
	entries, err := os.ReadDir(f.logDir)
	if err != nil {
		return []string{}
	}
	days := []string{}
	for _, e := range entries {
		name := e.Name()
		if strings.HasSuffix(name, ".log") && ValidDay(strings.TrimSuffix(name, ".log")) {
			days = append(days, strings.TrimSuffix(name, ".log"))
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(days)))
	return days
}

// ScanDay calls fn for every entry of the given day, oldest first.
func (f *FileLogger) ScanDay(date string, fn func(Entry)) error {
	if !ValidDay(date) {
		return os.ErrNotExist
	}
	f.flushIfCurrent(date)
	file, err := os.Open(filepath.Join(f.logDir, date+".log"))
	if err != nil {
		return err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64<<10), 1024*1024)
	for scanner.Scan() {
		var e Entry
		if json.Unmarshal(scanner.Bytes(), &e) == nil {
			fn(e)
		}
	}
	return scanner.Err()
}

// ReadDay returns entries of a day, newest first, after skipping offset
// entries; limit <= 0 returns everything. The second result is the total number
// of entries of that day. Only offset+limit entries are kept in memory.
func (f *FileLogger) ReadDay(date string, limit, offset int) ([]Entry, int) {
	if offset < 0 {
		offset = 0
	}
	keep := offset + limit
	if limit <= 0 {
		keep = 0 // unlimited
	}

	var ring []Entry
	head, total := 0, 0
	err := f.ScanDay(date, func(e Entry) {
		total++
		if keep == 0 {
			ring = append(ring, e)
			return
		}
		if len(ring) < keep {
			ring = append(ring, e)
			return
		}
		ring[head] = e
		head = (head + 1) % keep
	})
	if err != nil && total == 0 {
		return []Entry{}, 0
	}

	// Unroll ring into newest-first order
	n := len(ring)
	out := make([]Entry, 0, n)
	for i := 0; i < n; i++ {
		idx := (head - 1 - i + 2*n) % n
		if keep == 0 || len(ring) < keep {
			idx = n - 1 - i
		}
		out = append(out, ring[idx])
	}
	if offset >= len(out) {
		return []Entry{}, total
	}
	out = out[offset:]
	if limit > 0 && limit < len(out) {
		out = out[:limit]
	}
	return out, total
}

// Prune deletes daily log files older than keepDays days. keepDays <= 0 keeps
// everything. It returns the number of files removed.
func (f *FileLogger) Prune(keepDays int) int {
	if keepDays <= 0 {
		return 0
	}
	cutoff := time.Now().AddDate(0, 0, -keepDays).Format("2006-01-02")
	removed := 0
	for _, day := range f.ListDays() {
		if day < cutoff {
			if os.Remove(filepath.Join(f.logDir, day+".log")) == nil {
				removed++
			}
		}
	}
	return removed
}

// Close flushes and closes the current file handle.
func (f *FileLogger) Close() {
	f.once.Do(func() { close(f.stop) })
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.curFile != nil {
		f.writer.Flush()
		f.curFile.Close()
		f.curFile = nil
		f.writer = nil
		f.curDate = ""
	}
}
