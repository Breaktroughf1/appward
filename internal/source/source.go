// Package source turns scan targets (directories, files, mobile packages and
// web URLs) into a stream of artifacts to inspect.
//
// Archives are read in memory and never extracted to disk, so path traversal
// in entry names is harmless. Hard limits protect against zip bombs.
package source

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode/utf8"
)

// Limits bound how much is read.
type Limits struct {
	MaxFileBytes  int64 // per artifact
	MaxTotalBytes int64 // across the whole scan
	MaxEntries    int   // archive entries per archive
	MaxDepth      int   // archive nesting
}

// DefaultLimits are generous enough for large production apps.
var DefaultLimits = Limits{
	MaxFileBytes:  128 << 20,
	MaxTotalBytes: 2 << 30,
	MaxEntries:    100_000,
	MaxDepth:      2,
}

// Artifact is one file's content.
type Artifact struct {
	// ID uniquely identifies this artifact instance within the process.
	// It is assigned by Walker (and Fetcher) on emission when empty.
	// Display names are not unique: an archive can contain two entries
	// with the same name, so downstream pairing must use ID, while Name
	// remains the human-readable label for reports. Manually constructed
	// artifacts may leave ID empty, in which case callers fall back to
	// Name.
	ID     string
	Name   string // display path, archive members as outer.apk!inner/path
	Data   []byte
	Binary bool
}

// artifactSeq hands out process-unique artifact IDs. A single global
// counter (rather than a per-Walker one) keeps IDs distinct even when
// several walkers feed one scanner.
var artifactSeq atomic.Uint64

func nextArtifactID() string {
	return strconv.FormatUint(artifactSeq.Add(1), 10)
}

// Visitor receives artifacts; returning an error stops the walk.
type Visitor func(Artifact) error

// Walker walks targets.
type Walker struct {
	Limits  Limits
	Fetcher *Fetcher // nil disables URL targets
	// Warn receives non-fatal problems (skipped files, limits hit).
	Warn  func(string)
	total int64
}

var errTotal = errors.New("total scan size limit reached")

var skipDirs = map[string]bool{".git": true, "node_modules": true, ".hg": true, ".svn": true,
	"__pycache__": true, ".venv": true, ".gradle": true, ".idea": true, "Pods": false}

var skipExt = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".ico": true, ".bmp": true,
	".ttf": true, ".otf": true, ".woff": true, ".woff2": true, ".eot": true,
	".mp3": true, ".mp4": true, ".m4a": true, ".ogg": true, ".wav": true, ".webm": true, ".mov": true,
	".pdf": true, ".psd": true, ".svgz": true, ".heic": true, ".avif": true, ".car": false,
}

var archiveExt = map[string]bool{".apk": true, ".aab": true, ".xapk": true, ".apks": true,
	".ipa": true, ".zip": true, ".apkm": true}

// Walk visits every artifact reachable from target.
func (w *Walker) Walk(ctx context.Context, target string, visit Visitor) error {
	if w.Warn == nil {
		w.Warn = func(string) {}
	}
	if strings.HasPrefix(target, "https://") || strings.HasPrefix(target, "http://") {
		if w.Fetcher == nil {
			return fmt.Errorf("%s: URL targets are disabled", target)
		}
		return w.Fetcher.Walk(ctx, target, func(a Artifact) error { return w.emit(a, visit) })
	}
	st, err := os.Stat(target)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return w.file(target, filepath.ToSlash(target), visit)
	}
	return filepath.WalkDir(target, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			w.Warn(fmt.Sprintf("%s: %v", p, err))
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() {
			if p != target && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil // symlinks and devices are not followed
		}
		err = w.file(p, filepath.ToSlash(p), visit)
		if errors.Is(err, errTotal) {
			return err
		}
		if err != nil {
			w.Warn(fmt.Sprintf("%s: %v", p, err))
		}
		return nil
	})
}

func (w *Walker) file(p, name string, visit Visitor) error {
	ext := strings.ToLower(filepath.Ext(p))
	if skipExt[ext] {
		return nil
	}
	st, err := os.Stat(p)
	if err != nil {
		return err
	}
	if st.Size() > w.Limits.MaxFileBytes && !archiveExt[ext] {
		w.Warn(fmt.Sprintf("%s: skipped, larger than %d bytes", name, w.Limits.MaxFileBytes))
		return nil
	}
	if archiveExt[ext] {
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		zr, err := zip.NewReader(f, st.Size())
		if err != nil {
			return fmt.Errorf("not a valid %s archive: %w", ext, err)
		}
		return w.archive(zr, name, 1, visit)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	return w.emit(Artifact{Name: name, Data: data, Binary: isBinary(data)}, visit)
}

func (w *Walker) archive(zr *zip.Reader, prefix string, depth int, visit Visitor) error {
	if len(zr.File) > w.Limits.MaxEntries {
		return fmt.Errorf("%s: %d entries exceeds limit %d", prefix, len(zr.File), w.Limits.MaxEntries)
	}
	for _, zf := range zr.File {
		if zf.FileInfo().IsDir() {
			continue
		}
		name := prefix + "!" + zf.Name
		ext := strings.ToLower(path.Ext(zf.Name))
		if skipExt[ext] || strings.HasPrefix(zf.Name, "META-INF/") && (ext == ".rsa" || ext == ".sf" || ext == ".ec") {
			continue
		}
		if zf.UncompressedSize64 > uint64(w.Limits.MaxFileBytes) { //nolint:gosec // limits are positive constants
			w.Warn(fmt.Sprintf("%s: skipped, larger than %d bytes", name, w.Limits.MaxFileBytes))
			continue
		}
		data, err := readEntry(zf, w.Limits.MaxFileBytes)
		if err != nil {
			w.Warn(fmt.Sprintf("%s: %v", name, err))
			continue
		}
		if archiveExt[ext] && depth < w.Limits.MaxDepth {
			inner, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
			if err == nil {
				if err := w.archive(inner, name, depth+1, visit); err != nil {
					if errors.Is(err, errTotal) {
						return err
					}
					w.Warn(err.Error())
				}
				continue
			}
		}
		if err := w.emit(Artifact{Name: name, Data: data, Binary: isBinary(data)}, visit); err != nil {
			return err
		}
	}
	return nil
}

// readEntry reads at most limit bytes regardless of the declared size, which
// archive headers can lie about.
func readEntry(zf *zip.File, limit int64) ([]byte, error) {
	rc, err := zf.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("decompresses to more than %d bytes", limit)
	}
	return data, nil
}

func (w *Walker) emit(a Artifact, visit Visitor) error {
	if a.ID == "" {
		a.ID = nextArtifactID()
	}
	w.total += int64(len(a.Data))
	if w.total > w.Limits.MaxTotalBytes {
		return errTotal
	}
	return visit(a)
}

func isBinary(data []byte) bool {
	head := data
	if len(head) > 8192 {
		head = head[:8192]
	}
	if bytes.IndexByte(head, 0) >= 0 {
		return true
	}
	// Allow a truncated multi-byte rune at the cut.
	for i := 0; i < 4 && len(head) > 0; i++ {
		if utf8.Valid(head) {
			return false
		}
		head = head[:len(head)-1]
	}
	return true
}
