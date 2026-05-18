// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package dns

import (
	"container/list"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type cacheEntry struct {
	key     string
	raw     []byte
	stored  time.Time
	expires time.Time
}

// Cache is a size-bounded LRU of complete DNS responses.
type Cache struct {
	mu     sync.Mutex
	max    int
	minTTL uint32
	maxTTL uint32
	ll     *list.List
	m      map[string]*list.Element
	Hits   atomic.Uint64
	Misses atomic.Uint64
}

func NewCache(size, minTTL, maxTTL int) *Cache {
	if maxTTL <= 0 {
		maxTTL = 86400
	}
	return &Cache{max: size, minTTL: uint32(minTTL), maxTTL: uint32(maxTTL), ll: list.New(), m: map[string]*list.Element{}}
}

func cacheKey(m *Msg) string {
	k := m.QName + "/" + TypeString(m.QType)
	if m.DO {
		k += "/do"
	}
	return k
}

// Get returns a response adjusted for age with the query ID, or nil.
func (c *Cache) Get(q *Msg) []byte {
	if c.max <= 0 {
		return nil
	}
	k := cacheKey(q)
	c.mu.Lock()
	el, ok := c.m[k]
	if !ok {
		c.mu.Unlock()
		c.Misses.Add(1)
		return nil
	}
	e := el.Value.(*cacheEntry)
	now := time.Now()
	if now.After(e.expires) {
		c.ll.Remove(el)
		delete(c.m, k)
		c.mu.Unlock()
		c.Misses.Add(1)
		return nil
	}
	c.ll.MoveToFront(el)
	raw := append([]byte{}, e.raw...)
	age := uint32(now.Sub(e.stored).Seconds())
	c.mu.Unlock()
	m, err := Parse(raw)
	if err != nil {
		return nil
	}
	m.AdjustTTLs(age)
	m.SetID(q.ID)
	c.Hits.Add(1)
	return m.Raw
}
