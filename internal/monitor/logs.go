// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
// Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.

package monitor

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Event is a log record. Common keys: ts (RFC3339Nano), stream, severity, msg.
type Event map[string]any

func NewEvent(stream string, fields map[string]any) Event {
	e := Event{"ts": time.Now().UTC().Format(time.RFC3339Nano), "stream": stream}
	for k, v := range fields {
		e[k] = v
	}
	return e
}

func (e Event) Stream() string { s, _ := e["stream"].(string); return s }

func (e Event) Time() time.Time {
	s, _ := e["ts"].(string)
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}

func (e Event) Str(k string) string {
	switch v := e[k].(type) {
	case string:
		return v
	case nil:
		return ""
	default:
		return fmt.Sprint(v)
	}
}

// ---------------------------------------------------------------- bus

type subscriber struct {
	ch      chan Event
	streams map[string]bool
	dropped atomic.Uint64
}

// Bus fans out events to subscribers without ever blocking producers.
type Bus struct {
	mu   sync.RWMutex
	subs map[*subscriber]bool
}

func NewBus() *Bus { return &Bus{subs: map[*subscriber]bool{}} }

func (b *Bus) Subscribe(streams []string, buf int) (<-chan Event, func()) {
	s := &subscriber{ch: make(chan Event, buf), streams: map[string]bool{}}
	for _, x := range streams {
		s.streams[x] = true
	}
	b.mu.Lock()
	b.subs[s] = true
	b.mu.Unlock()
	return s.ch, func() {
		b.mu.Lock()
		if b.subs[s] {
			delete(b.subs, s)
			close(s.ch)
		}
		b.mu.Unlock()
	}
}

func (b *Bus) Publish(e Event) {
	st := e.Stream()
	b.mu.RLock()
	defer b.mu.RUnlock()
	for s := range b.subs {
		if len(s.streams) > 0 && !s.streams[st] && !(s.streams["events"] && st != "metrics") {
			continue
		}
		select {
		case s.ch <- e:
		default:
			s.dropped.Add(1)
		}
	}
}

// ---------------------------------------------------------------- store

// LogStore writes one JSONL file per stream per day; older days are gzipped.
type LogStore struct {
	dir   string
	mu    sync.Mutex
	files map[string]*logFile
	days  int
	maxMB int
}

type logFile struct {
	day string
	fh  *os.File
	w   *bufio.Writer
}

func NewLogStore(dir string, days, maxMB int) *LogStore {
	_ = os.MkdirAll(dir, 0o750)
	ls := &LogStore{dir: dir, files: map[string]*logFile{}, days: days, maxMB: maxMB}
	go func() {
		t := time.NewTicker(2 * time.Second)
		h := time.NewTicker(time.Hour)
		ls.maintain()
		for {
			select {
			case <-t.C:
				ls.Flush()
			case <-h.C:
				ls.maintain()
			}
		}
	}()
	return ls
}

func (ls *LogStore) SetRetention(days, maxMB int) {
	ls.mu.Lock()
	ls.days, ls.maxMB = days, maxMB
	ls.mu.Unlock()
}

func (ls *LogStore) Write(e Event) {
	st := e.Stream()
	if st == "" || st == "dns" || st == "metrics" { // dns is written by vixia-dns itself
		return
	}
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	day := e.Time().Format("2006-01-02")
	ls.mu.Lock()
	defer ls.mu.Unlock()
	f := ls.files[st]
	if f == nil || f.day != day {
		if f != nil {
			f.w.Flush()
			f.fh.Close()
		}
		d := filepath.Join(ls.dir, st)
		_ = os.MkdirAll(d, 0o750)
		fh, err := os.OpenFile(filepath.Join(d, day+".jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
		if err != nil {
			return
		}
		f = &logFile{day: day, fh: fh, w: bufio.NewWriterSize(fh, 32*1024)}
		ls.files[st] = f
	}
	f.w.Write(b)
	f.w.WriteByte('\n')
}
