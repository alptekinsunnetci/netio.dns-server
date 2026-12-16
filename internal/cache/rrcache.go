package cache

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
)

type rrKey struct {
	Name string
	Type uint16
}

type negKey struct {
	Name  string
	Type  uint16
	Rcode int
}

type rrValue[T any] struct {
	StoredAt time.Time
	ExpireAt time.Time
	Data     T
}

type CacheStats struct {
	PositiveEntries int     `json:"positive_entries"`
	NegativeEntries int     `json:"negative_entries"`
	Hits            int64   `json:"hits"`
	Misses          int64   `json:"misses"`
	HitRate         float64 `json:"hit_rate"`
}

type negValue struct {
	Rcode int
}

type RRCaches[T any] struct {
	posMu  sync.Mutex
	negMu  sync.Mutex
	pos    *lru.Cache[rrKey, rrValue[T]]
	neg    *lru.Cache[negKey, rrValue[negValue]]
	hits   atomic.Int64
	misses atomic.Int64
}

func NewRRCaches[T any](capacity int) (*RRCaches[T], error) {
	if capacity < 10 {
		capacity = 10
	}
	pos, err := lru.New[rrKey, rrValue[T]](capacity)
	if err != nil {
		return nil, err
	}
	neg, err := lru.New[negKey, rrValue[negValue]](capacity / 10)
	if err != nil {
		return nil, err
	}
	return &RRCaches[T]{pos: pos, neg: neg}, nil
}

func (c *RRCaches[T]) key(name string, qtype uint16) rrKey {
	return rrKey{Name: strings.ToLower(name), Type: qtype}
}

func (c *RRCaches[T]) GetPositive(name string, qtype uint16) (T, bool) {
	var zero T
	k := c.key(name, qtype)
	c.posMu.Lock()
	defer c.posMu.Unlock()
	if v, ok := c.pos.Get(k); ok {
		if time.Now().Before(v.ExpireAt) {
			c.hits.Add(1)
			return v.Data, true
		}
		c.pos.Remove(k)
	}
	c.misses.Add(1)
	return zero, false
}

// GetPositiveAged returns a cached entry together with its age, so callers can
// decrement TTLs before handing the data out.
func (c *RRCaches[T]) GetPositiveAged(name string, qtype uint16) (T, time.Duration, bool) {
	var zero T
	k := c.key(name, qtype)
	c.posMu.Lock()
	defer c.posMu.Unlock()
	if v, ok := c.pos.Get(k); ok {
		now := time.Now()
		if now.Before(v.ExpireAt) {
			c.hits.Add(1)
			return v.Data, now.Sub(v.StoredAt), true
		}
		c.pos.Remove(k)
	}
	c.misses.Add(1)
	return zero, 0, false
}

func (c *RRCaches[T]) Stats() CacheStats {
	c.posMu.Lock()
	posLen := c.pos.Len()
	c.posMu.Unlock()
	c.negMu.Lock()
	negLen := c.neg.Len()
	c.negMu.Unlock()
	h := c.hits.Load()
	m := c.misses.Load()
	var rate float64
	if total := h + m; total > 0 {
		rate = float64(h) / float64(total) * 100
	}
	return CacheStats{
		PositiveEntries: posLen,
		NegativeEntries: negLen,
		Hits:            h,
		Misses:          m,
		HitRate:         rate,
	}
}

func (c *RRCaches[T]) Flush() {
	c.posMu.Lock()
	c.pos.Purge()
	c.posMu.Unlock()
	c.negMu.Lock()
	c.neg.Purge()
	c.negMu.Unlock()
}

func (c *RRCaches[T]) PutPositive(name string, qtype uint16, data T, ttl time.Duration) {
	c.posMu.Lock()
	defer c.posMu.Unlock()
	now := time.Now()
	c.pos.Add(c.key(name, qtype), rrValue[T]{StoredAt: now, ExpireAt: now.Add(ttl), Data: data})
}

func (c *RRCaches[T]) GetNegative(name string, qtype uint16, rcode int) bool {
	c.negMu.Lock()
	defer c.negMu.Unlock()
	k := negKey{Name: strings.ToLower(name), Type: qtype, Rcode: rcode}
	if v, ok := c.neg.Get(k); ok {
		if time.Now().Before(v.ExpireAt) {
			return true
		}
		c.neg.Remove(k)
	}
	return false
}

// GetNegativeRcode checks if there's any negative cache entry for name+type, returning the rcode.
func (c *RRCaches[T]) GetNegativeRcode(name string, qtype uint16) (int, bool) {
	c.negMu.Lock()
	defer c.negMu.Unlock()
	// Check common rcodes: NXDOMAIN and NODATA (stored as RcodeSuccess with no answers)
	for _, rc := range []int{3, 0} { // dns.RcodeNameError=3, dns.RcodeSuccess=0
		k := negKey{Name: strings.ToLower(name), Type: qtype, Rcode: rc}
		if v, ok := c.neg.Get(k); ok {
			if time.Now().Before(v.ExpireAt) {
				c.hits.Add(1)
				return v.Data.Rcode, true
			}
			c.neg.Remove(k)
		}
	}
	return 0, false
}

func (c *RRCaches[T]) PutNegative(name string, qtype uint16, rcode int, ttl time.Duration) {
	c.negMu.Lock()
	defer c.negMu.Unlock()
	now := time.Now()
	c.neg.Add(negKey{Name: strings.ToLower(name), Type: qtype, Rcode: rcode}, rrValue[negValue]{StoredAt: now, ExpireAt: now.Add(ttl), Data: negValue{Rcode: rcode}})
}

// InvalidateZone removes all entries at or below zone (label boundary aware).
func (c *RRCaches[T]) InvalidateZone(zone string) {
	zone = strings.ToLower(zone)
	if !strings.HasSuffix(zone, ".") {
		zone += "."
	}
	under := func(name string) bool {
		return zone == "." || name == zone || strings.HasSuffix(name, "."+zone)
	}
	c.posMu.Lock()
	for _, k := range c.pos.Keys() {
		if under(k.Name) {
			c.pos.Remove(k)
		}
	}
	c.posMu.Unlock()
	c.negMu.Lock()
	for _, k := range c.neg.Keys() {
		if under(k.Name) {
			c.neg.Remove(k)
		}
	}
	c.negMu.Unlock()
}
