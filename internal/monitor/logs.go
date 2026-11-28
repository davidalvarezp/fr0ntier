// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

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
	if st == "" || st == "dns" || st == "metrics" { // dns is written by fr0ntier-dns itself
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

func (ls *LogStore) Flush() {
	ls.mu.Lock()
	for _, f := range ls.files {
		f.w.Flush()
	}
	ls.mu.Unlock()
}

// maintain compresses past days and enforces retention.
func (ls *LogStore) maintain() {
	ls.mu.Lock()
	days, maxMB := ls.days, ls.maxMB
	ls.mu.Unlock()
	today := time.Now().UTC().Format("2006-01-02")
	cut := time.Now().AddDate(0, 0, -days).Format("2006-01-02")
	type fi struct {
		path string
		day  string
		size int64
	}
	var all []fi
	streams, _ := os.ReadDir(ls.dir)
	for _, s := range streams {
		if !s.IsDir() {
			continue
		}
		d := filepath.Join(ls.dir, s.Name())
		ents, _ := os.ReadDir(d)
		for _, e := range ents {
			name := e.Name()
			day := strings.TrimSuffix(strings.TrimSuffix(name, ".gz"), ".jsonl")
			p := filepath.Join(d, name)
			if days > 0 && day < cut {
				os.Remove(p)
				continue
			}
			if strings.HasSuffix(name, ".jsonl") && day < today && s.Name() != "dns" {
				if gzipFile(p) == nil {
					p += ".gz"
				}
			}
			if st, err := os.Stat(p); err == nil {
				all = append(all, fi{p, day, st.Size()})
			}
		}
	}
	if maxMB <= 0 {
		return
	}
	var total int64
	for _, f := range all {
		total += f.size
	}
	sort.Slice(all, func(i, j int) bool { return all[i].day < all[j].day })
	for _, f := range all {
		if total <= int64(maxMB)<<20 || f.day == today {
			break
		}
		os.Remove(f.path)
		total -= f.size
	}
}

func gzipFile(p string) error {
	in, err := os.Open(p)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(p + ".gz.tmp")
	if err != nil {
		return err
	}
	zw := gzip.NewWriter(out)
	if _, err := io.Copy(zw, in); err != nil {
		out.Close()
		os.Remove(p + ".gz.tmp")
		return err
	}
	zw.Close()
	out.Close()
	if err := os.Rename(p+".gz.tmp", p+".gz"); err != nil {
		return err
	}
	return os.Remove(p)
}

// Query filters log events.
type Query struct {
	Stream string            `json:"stream"`
	From   time.Time         `json:"from"`
	To     time.Time         `json:"to"`
	Text   string            `json:"q"`
	Fields map[string]string `json:"fields"`
	Limit  int               `json:"limit"`
}

// Search scans newest files first and returns at most Limit events, newest first.
func (ls *LogStore) Search(q Query) ([]Event, error) {
	ls.Flush()
	if q.Limit <= 0 || q.Limit > 5000 {
		q.Limit = 500
	}
	if q.To.IsZero() {
		q.To = time.Now()
	}
	if q.From.IsZero() {
		q.From = q.To.Add(-24 * time.Hour)
	}
	d := filepath.Join(ls.dir, filepath.Base(q.Stream))
	ents, err := os.ReadDir(d)
	if err != nil {
		return []Event{}, nil
	}
	var files []string
	for _, e := range ents {
		day := strings.TrimSuffix(strings.TrimSuffix(e.Name(), ".gz"), ".jsonl")
		if day >= q.From.UTC().Format("2006-01-02") && day <= q.To.UTC().Format("2006-01-02") {
			files = append(files, filepath.Join(d, e.Name()))
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(files)))
	text := strings.ToLower(q.Text)
	out := []Event{}
	for _, f := range files {
		ring := make([]Event, 0, q.Limit)
		err := scanFile(f, func(line []byte) {
			if text != "" && !strings.Contains(strings.ToLower(string(line)), text) {
				return
			}
			var e Event
			if json.Unmarshal(line, &e) != nil {
				return
			}
			t := e.Time()
			if t.Before(q.From) || t.After(q.To) {
				return
			}
			for k, v := range q.Fields {
				if v != "" && e.Str(k) != v {
					return
				}
			}
			if len(ring) == q.Limit {
				copy(ring, ring[1:])
				ring = ring[:q.Limit-1]
			}
			ring = append(ring, e)
		})
		if err != nil {
			continue
		}
		for i := len(ring) - 1; i >= 0 && len(out) < q.Limit; i-- {
			out = append(out, ring[i])
		}
		if len(out) >= q.Limit {
			break
		}
	}
	if out == nil {
		out = []Event{}
	}
	return out, nil
}

func scanFile(path string, fn func([]byte)) error {
	fh, err := os.Open(path)
	if err != nil {
		return err
	}
	defer fh.Close()
	var r io.Reader = fh
	if strings.HasSuffix(path, ".gz") {
		zr, err := gzip.NewReader(fh)
		if err != nil {
			return err
		}
		defer zr.Close()
		r = zr
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		fn(sc.Bytes())
	}
	return sc.Err()
}

// Streams returns the streams with stored logs and their disk usage.
func (ls *LogStore) Streams() map[string]int64 {
	out := map[string]int64{}
	streams, _ := os.ReadDir(ls.dir)
	for _, s := range streams {
		if !s.IsDir() {
			continue
		}
		ents, _ := os.ReadDir(filepath.Join(ls.dir, s.Name()))
		for _, e := range ents {
			if i, err := e.Info(); err == nil {
				out[s.Name()] += i.Size()
			}
		}
	}
	return out
}
