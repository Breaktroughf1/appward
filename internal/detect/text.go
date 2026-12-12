// Package detect finds credentials and backend identifiers in app artifacts.
package detect

import (
	"sort"
	"strings"

	"github.com/Breaktroughf1/appward/internal/finding"
	"github.com/Breaktroughf1/appward/internal/source"
)

// MinRun is the shortest printable run extracted from binaries.
const MinRun = 6

// Doc is an artifact prepared for regex scanning.
type Doc struct {
	Name       string
	Text       string
	artifactID string // unique source identity, if the walker assigned one
	binary     bool
	runs       []run // binary: maps text positions back to file offsets
	lineStarts []int // text: start index of each line
}

type run struct {
	textStart int
	offset    int64
	width     int64 // bytes per character: 1 for ASCII, 2 for UTF-16LE
}

// Prepare converts an artifact into scannable text.
func Prepare(a source.Artifact) *Doc {
	d := &Doc{Name: a.Name, artifactID: a.ID, binary: a.Binary}
	if !a.Binary {
		d.Text = string(a.Data)
		d.lineStarts = []int{0}
		for i := 0; i < len(d.Text); i++ {
			if d.Text[i] == '\n' {
				d.lineStarts = append(d.lineStarts, i+1)
			}
		}
		return d
	}
	type found struct {
		off   int64
		s     string
		width int64
	}
	var all []found
	data := a.Data
	// ASCII runs.
	start := -1
	for i := 0; i <= len(data); i++ {
		if i < len(data) && data[i] >= 0x20 && data[i] < 0x7f {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && i-start >= MinRun {
			all = append(all, found{int64(start), string(data[start:i]), 1})
		}
		start = -1
	}
	// UTF-16LE runs of ASCII-range characters (Android AXML / resources.arsc).
	for parity := 0; parity < 2; parity++ {
		var b strings.Builder
		start = -1
		for i := parity; i+1 < len(data)+1; i += 2 {
			ok := i+1 < len(data) && data[i+1] == 0 && data[i] >= 0x20 && data[i] < 0x7f
			if ok {
				if start < 0 {
					start = i
					b.Reset()
				}
				b.WriteByte(data[i])
				continue
			}
			if start >= 0 && b.Len() >= MinRun {
				all = append(all, found{int64(start), b.String(), 2})
			}
			start = -1
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].off < all[j].off })
	var sb strings.Builder
	for _, f := range all {
		d.runs = append(d.runs, run{textStart: sb.Len(), offset: f.off, width: f.width})
		sb.WriteString(f.s)
		sb.WriteByte('\n')
	}
	d.Text = sb.String()
	return d
}

// Locate maps a text index to a location.
func (d *Doc) Locate(idx int) finding.Location {
	loc := finding.Location{Artifact: d.Name, ArtifactID: d.artifactID}
	if d.binary {
		i := sort.Search(len(d.runs), func(i int) bool { return d.runs[i].textStart > idx }) - 1
		if i >= 0 {
			r := d.runs[i]
			loc.Offset = r.offset + int64(idx-r.textStart)*r.width
		}
		return loc
	}
	loc.Line = sort.Search(len(d.lineStarts), func(i int) bool { return d.lineStarts[i] > idx })
	return loc
}
