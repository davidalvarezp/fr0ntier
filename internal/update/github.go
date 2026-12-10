// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package update

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DefaultAPI is the GitHub API endpoint of the official repository.
const DefaultAPI = "https://api.github.com/repos/davidalvarezp/fr0ntier"

// Release is a published fr0ntier release.
type Release struct {
	Version    string            `json:"version"`
	Tag        string            `json:"tag"`
	Name       string            `json:"name"`
	Notes      string            `json:"notes"`
	URL        string            `json:"url"`
	Published  time.Time         `json:"published"`
	Prerelease bool              `json:"prerelease"`
	Assets     map[string]string `json:"assets,omitempty"` // file name -> download URL
}

type ghRelease struct {
	TagName     string    `json:"tag_name"`
	Name        string    `json:"name"`
	Body        string    `json:"body"`
	HTMLURL     string    `json:"html_url"`
	Draft       bool      `json:"draft"`
	Prerelease  bool      `json:"prerelease"`
	PublishedAt time.Time `json:"published_at"`
	Assets      []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
	} `json:"assets"`
}

const maxNotes = 20000

// newClient returns an HTTP client that only follows redirects to HTTPS.
func newClient() *http.Client {
	return &http.Client{
		Timeout: 15 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "https" {
				return fmt.Errorf("refusing redirect to %s (HTTPS only)", req.URL.Scheme)
			}
			return nil
		},
	}
}

// Latest returns the newest release of the channel ("stable" ignores
// pre-releases, "beta" includes them). Drafts and tags that are not semantic
// versions are ignored.
func Latest(ctx context.Context, c *http.Client, api, userAgent, channel string) (*Release, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(api, "/")+"/releases?per_page=30", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", userAgent)
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cannot reach GitHub: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("GitHub answered %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	var list []ghRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&list); err != nil {
		return nil, fmt.Errorf("unexpected answer from GitHub: %w", err)
	}
	var best *Release
	for _, g := range list {
		if g.Draft || !ValidVersion(g.TagName) {
			continue
		}
		v := strings.TrimPrefix(g.TagName, "v")
		pre := g.Prerelease || IsPrerelease(v)
		if pre && channel != "beta" {
			continue
		}
		if best != nil && Compare(v, best.Version) <= 0 {
			continue
		}
		r := &Release{Version: v, Tag: g.TagName, Name: g.Name, Notes: g.Body, URL: g.HTMLURL, Published: g.PublishedAt,
			Prerelease: pre, Assets: map[string]string{}}
		if len(r.Notes) > maxNotes {
			r.Notes = r.Notes[:maxNotes] + "\n…"
		}
		for _, a := range g.Assets {
			if u, err := url.Parse(a.URL); err == nil && u.Scheme == "https" {
				r.Assets[a.Name] = a.URL
			}
		}
		best = r
	}
	if best == nil {
		return nil, errors.New("no published release found")
	}
	return best, nil
}

// fetch downloads url into w (at most limit bytes).
func fetch(ctx context.Context, c *http.Client, rawURL, userAgent string, limit int64, w io.Writer) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" {
		return fmt.Errorf("refusing non-HTTPS download %q", rawURL)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/octet-stream")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: %s", u.Path, resp.Status)
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return err
	}
	if n > limit {
		return fmt.Errorf("download %s: larger than %d bytes", u.Path, limit)
	}
	return nil
}
