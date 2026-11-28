// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package monitor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/davidalvarezp/fr0ntier/internal/config"
	"github.com/davidalvarezp/fr0ntier/internal/mail"
)

// ActiveAlert is a firing or pending alert instance.
type ActiveAlert struct {
	Rule      string    `json:"rule"`
	Series    string    `json:"series"`
	Labels    Labels    `json:"labels"`
	Severity  string    `json:"severity"`
	State     string    `json:"state"` // pending, firing
	Value     float64   `json:"value"`
	Threshold float64   `json:"threshold"`
	Operator  string    `json:"operator"`
	Since     time.Time `json:"since"`
	FiredAt   time.Time `json:"fired_at,omitempty"`
}

type Alerter struct {
	mu        sync.Mutex
	rules     []config.Alert
	notifiers map[string]config.Notifier
	active    map[string]*ActiveAlert
	history   []ActiveAlert
	events    func(Event)
	log       *slog.Logger
	host      string
	mail      *mail.Server // system e-mail server (nil when disabled)
}

func NewAlerter(log *slog.Logger, events func(Event)) *Alerter {
	h, _ := os.Hostname()
	return &Alerter{active: map[string]*ActiveAlert{}, notifiers: map[string]config.Notifier{}, events: events, log: log, host: h}
}

func (a *Alerter) Configure(c *config.Config) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.rules = c.Monitoring.Alerts
	a.notifiers = map[string]config.Notifier{}
	a.mail = SystemMail(c)
	for _, n := range c.Monitoring.Notifiers {
		a.notifiers[n.Name] = n
	}
	keep := map[string]bool{}
	for _, r := range a.rules {
		keep[r.Name] = r.Enabled
	}
	for k, v := range a.active {
		if !keep[v.Rule] {
			delete(a.active, k)
		}
	}
}

func cmp(op string, v, th float64) bool {
	switch op {
	case ">":
		return v > th
	case "<":
		return v < th
	case ">=":
		return v >= th
	case "<=":
		return v <= th
	case "==":
		return v == th
	case "!=":
		return v != th
	}
	return false
}

// Evaluate checks all rules against the latest samples.
func (a *Alerter) Evaluate(samples []Sample, now time.Time) {
	a.mu.Lock()
	rules := a.rules
	a.mu.Unlock()
	var notify []struct {
		al    ActiveAlert
		rule  config.Alert
		state string
	}
	a.mu.Lock()
	seen := map[string]bool{}
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		filter := ParseLabels(r.Labels)
		for _, s := range samples {
			if s.Name != r.Metric || s.Counter {
				continue
			}
			match := true
			for k, v := range filter {
				if s.Labels[k] != v {
					match = false
				}
			}
			if !match {
				continue
			}
			key := r.Name + "|" + SeriesKey(s.Name, s.Labels)
			seen[key] = true
			cond := cmp(r.Operator, s.Value, r.Threshold)
			al, exists := a.active[key]
			switch {
			case cond && !exists:
				al = &ActiveAlert{Rule: r.Name, Series: SeriesKey(s.Name, s.Labels), Labels: s.Labels, Severity: r.Severity, State: "pending",
					Value: s.Value, Threshold: r.Threshold, Operator: r.Operator, Since: now}
				a.active[key] = al
				fallthrough
			case cond && exists:
				al.Value = s.Value
				if al.State == "pending" && now.Sub(al.Since) >= time.Duration(r.ForSec)*time.Second {
					al.State, al.FiredAt = "firing", now
					notify = append(notify, struct {
						al    ActiveAlert
						rule  config.Alert
						state string
					}{*al, r, "firing"})
				}
			case !cond && exists:
				if al.State == "firing" {
					al.Value = s.Value
					notify = append(notify, struct {
						al    ActiveAlert
						rule  config.Alert
						state string
					}{*al, r, "resolved"})
					a.history = append(a.history, *al)
					if len(a.history) > 200 {
						a.history = a.history[1:]
					}
				}
				delete(a.active, key)
			}
		}
	}
	for k, al := range a.active { // series disappeared
		if !seen[k] && al.State == "pending" {
			delete(a.active, k)
		}
	}
	a.mu.Unlock()
	for _, n := range notify {
		ev := NewEvent("alert", map[string]any{"rule": n.al.Rule, "state": n.state, "severity": n.al.Severity, "series": n.al.Series,
			"value": n.al.Value, "threshold": n.al.Threshold, "operator": n.al.Operator, "host": a.host})
		if a.events != nil {
			a.events(ev)
		}
		for _, name := range n.rule.Notify {
			a.mu.Lock()
			nt, ok := a.notifiers[name]
			a.mu.Unlock()
			if ok && nt.Enabled {
				go func(nt config.Notifier, al ActiveAlert, state string) {
					a.mu.Lock()
					sys := a.mail
					a.mu.Unlock()
					if err := Notify(nt, sys, a.host, al, state); err != nil {
						a.log.Warn("notification failed", "notifier", nt.Name, "err", err)
					}
				}(nt, n.al, n.state)
			}
		}
	}
}

func (a *Alerter) Active() []ActiveAlert {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []ActiveAlert{}
	for _, v := range a.active {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Since.After(out[j].Since) })
	return out
}

func (a *Alerter) History() []ActiveAlert {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := append([]ActiveAlert{}, a.history...)
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

func alertText(host string, al ActiveAlert, state string) (string, string) {
	icon := map[string]string{"firing": "[FIRING]", "resolved": "[RESOLVED]"}[state]
	title := fmt.Sprintf("%s %s on %s", icon, al.Rule, host)
	body := fmt.Sprintf("%s\nSeverity: %s\nSeries: %s\nValue: %.2f (threshold %s %.2f)\nSince: %s",
		title, al.Severity, al.Series, al.Value, al.Operator, al.Threshold, al.Since.Format(time.RFC3339))
	return title, body
}

var httpNotify = &http.Client{Timeout: 10 * time.Second}

func postJSON(u string, v any, hdr map[string]string) error {
	b, _ := json.Marshal(v)
	req, err := http.NewRequest(http.MethodPost, u, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := httpNotify.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

// Notify delivers one alert notification.
// SystemMail returns the e-mail server of the configuration, if enabled.
func SystemMail(c *config.Config) *mail.Server {
	if c == nil || !c.Email.Enabled {
		return nil
	}
	e := c.Email
	return &mail.Server{Host: e.Host, Port: e.Port, Security: e.Security, Username: e.Username, Password: e.Password, From: e.From, FromName: e.FromName}
}

// Notify sends an alert through a notifier. E-mail notifiers without their
// own SMTP server use the system e-mail server (sys).
func Notify(n config.Notifier, sys *mail.Server, host string, al ActiveAlert, state string) error {
	title, body := alertText(host, al, state)
	switch n.Type {
	case "webhook":
		hdr := map[string]string{}
		if n.Token != "" {
			hdr["Authorization"] = "Bearer " + n.Token
		}
		return postJSON(n.URL, map[string]any{"source": "fr0ntier", "host": host, "state": state, "alert": al}, hdr)
	case "slack":
		return postJSON(n.URL, map[string]string{"text": body}, nil)
	case "discord":
		return postJSON(n.URL, map[string]string{"content": body}, nil)
	case "ntfy":
		req, err := http.NewRequest(http.MethodPost, n.URL, strings.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Title", title)
		if al.Severity == "critical" && state == "firing" {
			req.Header.Set("Priority", "urgent")
		}
		if n.Token != "" {
			req.Header.Set("Authorization", "Bearer "+n.Token)
		}
		resp, err := httpNotify.Do(req)
		if err != nil {
			return err
		}
		resp.Body.Close()
		return nil
	case "telegram":
		u := "https://api.telegram.org/bot" + url.PathEscape(n.Token) + "/sendMessage"
		return postJSON(u, map[string]string{"chat_id": n.ChatID, "text": body}, nil)
	case "email":
		return sendMail(n, sys, title, body)
	}
	return fmt.Errorf("unknown notifier type %q", n.Type)
}

func sendMail(n config.Notifier, sys *mail.Server, subject, body string) error {
	var srv mail.Server
	switch {
	case n.SMTPHost != "":
		port := n.SMTPPort
		if port == 0 {
			port = 587
		}
		sec := "starttls"
		if port == 465 {
			sec = "tls"
		} else if port == 25 && n.Username == "" {
			sec = "none"
		}
		srv = mail.Server{Host: n.SMTPHost, Port: port, Security: sec, Username: n.Username, Password: n.Password, From: n.From}
	case sys != nil:
		srv = *sys
		if n.From != "" {
			srv.From = n.From
		}
	default:
		return fmt.Errorf("no SMTP server: set one on the notifier or enable System > E-mail Server")
	}
	var to []string
	for _, t := range strings.Split(n.To, ",") {
		if t = strings.TrimSpace(t); t != "" {
			to = append(to, t)
		}
	}
	return mail.Send(context.Background(), srv, mail.Message{To: to, Subject: subject, Text: body})
}
