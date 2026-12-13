package source

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Fetcher downloads a web page and the same-origin scripts it references.
// This only reads what any visitor's browser receives, so it needs no
// ownership attestation.
type Fetcher struct {
	Client     *http.Client
	AllowHTTP  bool
	MaxScripts int
	MaxBytes   int64
	UserAgent  string
}

// NewFetcher returns a Fetcher with safe defaults.
func NewFetcher(allowHTTP bool) *Fetcher {
	f := &Fetcher{AllowHTTP: allowHTTP, MaxScripts: 80, MaxBytes: 32 << 20, UserAgent: "appward"}
	f.Client = &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
				return errors.New("refusing https to http redirect")
			}
			return nil
		},
	}
	return f
}

var (
	scriptSrc = regexp.MustCompile(`(?i)<script\b[^>]*\bsrc\s*=\s*["']([^"'>]+)["']`)
	preload   = regexp.MustCompile(`(?i)<link\b[^>]*\brel\s*=\s*["'](?:modulepreload|preload)["'][^>]*\bhref\s*=\s*["']([^"'>]+\.m?js[^"'>]*)["']`)
	// Bundlers reference lazily loaded chunks by relative path inside JS.
	chunkRef = regexp.MustCompile(`["'](/?(?:_next/static|assets|static/js|_nuxt|build)/[A-Za-z0-9_./-]+\.m?js)["']`)
)

// Walk fetches target and its scripts.
func (f *Fetcher) Walk(ctx context.Context, target string, visit Visitor) error {
	base, err := url.Parse(target)
	if err != nil {
		return err
	}
	page, final, err := f.get(ctx, base)
	if err != nil {
		return err
	}
	if err := visit(Artifact{ID: nextArtifactID(), Name: final.String(), Data: page}); err != nil {
		return err
	}
	queue := []string{}
	seen := map[string]bool{}
	enqueue := func(ref string, from *url.URL) {
		u, err := from.Parse(strings.TrimSpace(ref))
		if err != nil || u.Host != final.Host || !f.schemeOK(u) {
			return
		}
		u.Fragment = ""
		if !seen[u.String()] {
			seen[u.String()] = true
			queue = append(queue, u.String())
		}
	}
	for _, re := range []*regexp.Regexp{scriptSrc, preload} {
		for _, m := range re.FindAllSubmatch(page, -1) {
			enqueue(string(m[1]), final)
		}
	}
	fetched := 0
	for len(queue) > 0 && fetched < f.MaxScripts {
		next := queue[0]
		queue = queue[1:]
		u, _ := url.Parse(next)
		data, _, err := f.get(ctx, u)
		fetched++
		if err != nil {
			continue
		}
		if err := visit(Artifact{ID: nextArtifactID(), Name: next, Data: data}); err != nil {
			return err
		}
		for _, m := range chunkRef.FindAllSubmatch(data, -1) {
			enqueue(string(m[1]), final)
		}
	}
	return nil
}

func (f *Fetcher) get(ctx context.Context, u *url.URL) ([]byte, *url.URL, error) {
	if !f.schemeOK(u) {
		return nil, nil, fmt.Errorf("%s: only https URLs are fetched (use --allow-http for local testing)", u)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", f.UserAgent)
	resp, err := f.Client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, f.MaxBytes+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(data)) > f.MaxBytes {
		return nil, nil, fmt.Errorf("%s: larger than %d bytes", u, f.MaxBytes)
	}
	return data, resp.Request.URL, nil
}

func (f *Fetcher) schemeOK(u *url.URL) bool {
	return u.Scheme == "https" || (f.AllowHTTP && u.Scheme == "http")
}
