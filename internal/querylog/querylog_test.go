package querylog

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestValidDay(t *testing.T) {
	for _, d := range []string{"2026-01-31", "2024-02-29"} {
		if !ValidDay(d) {
			t.Errorf("%s should be valid", d)
		}
	}
	for _, d := range []string{"", "../../etc/passwd", "2026-13-01", "2026-1-1", "2026-01-01.log"} {
		if ValidDay(d) {
			t.Errorf("%q should be invalid", d)
		}
	}
}

func TestReadDayPagingNewestFirst(t *testing.T) {
	dir := t.TempDir()
	fl, err := NewFileLogger(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer fl.Close()
	day := time.Date(2026, 3, 1, 10, 0, 0, 0, time.Local)
	for i := 0; i < 10; i++ {
		fl.Log(Entry{Timestamp: day.Add(time.Duration(i) * time.Second), Domain: fmt.Sprintf("d%d.example.", i)})
	}
	entries, total := fl.ReadDay("2026-03-01", 3, 2)
	if total != 10 || len(entries) != 3 {
		t.Fatalf("total=%d len=%d", total, len(entries))
	}
	if entries[0].Domain != "d7.example." || entries[2].Domain != "d5.example." {
		t.Fatalf("wrong page: %v, %v", entries[0].Domain, entries[2].Domain)
	}
	all, _ := fl.ReadDay("2026-03-01", 0, 0)
	if len(all) != 10 || all[0].Domain != "d9.example." {
		t.Fatalf("unlimited read wrong: %d %v", len(all), all[0].Domain)
	}
	if e, n := fl.ReadDay("../secret", 10, 0); len(e) != 0 || n != 0 {
		t.Fatal("invalid dates must not be read")
	}
}

func TestPrune(t *testing.T) {
	dir := t.TempDir()
	fl, _ := NewFileLogger(dir)
	defer fl.Close()
	old := time.Now().AddDate(0, 0, -40).Format("2006-01-02")
	recent := time.Now().AddDate(0, 0, -1).Format("2006-01-02")
	for _, d := range []string{old, recent} {
		if err := os.WriteFile(filepath.Join(dir, d+".log"), []byte("{}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if n := fl.Prune(30); n != 1 {
		t.Fatalf("expected 1 file removed, got %d", n)
	}
	if _, err := os.Stat(filepath.Join(dir, recent+".log")); err != nil {
		t.Fatal("recent log must be kept")
	}
}
