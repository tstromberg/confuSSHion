package web

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"k8s.io/klog/v2"

	"github.com/tstromberg/confuSSHion/pkg/atomdrift"
	"github.com/tstromberg/confuSSHion/pkg/master/store"
)

const (
	filesPageSize    = 50
	filesPageSizeMax = 100
)

// filesQuery is what a /files request asks for.
type filesQuery struct {
	url     url.Values
	Verdict string
	Search  string
	Shape   string // a malecule's shape, store.NoShape or ""
	Window  statsWindow
	Largest bool // clusters by size, not by age
	offset  int
	limit   int
}

// link is the URL of the same page with key set to value, from its first page.
func (q *filesQuery) link(key, value string) string {
	v := cloneQueryWithOffset(q.url, 0)
	if value == "" {
		v.Del(key)
	} else {
		v.Set(key, value)
	}
	if len(v) == 0 {
		return "/files"
	}
	return "/files?" + v.Encode()
}

// UnshapedURL lists the files with the same verdict that have no malecule.
func (q *filesQuery) UnshapedURL() string {
	return q.link("shape", store.NoShape)
}

// filter selects one row more than a page shows, to learn whether more follow.
func (q *filesQuery) filter() store.SampleFilter {
	return store.SampleFilter{
		Outcome: q.Verdict, Query: q.Search, Shape: q.Shape, Limit: q.limit + 1, Offset: q.offset,
	}
}

// fileLink is one choice of a filter.
type fileLink struct {
	Name    string
	URL     string
	Current bool
}

// filesPage is what both kinds of /files page show.
type filesPage struct { //nolint:govet // embeddedstructfieldcheck requires basePage first
	basePage

	Query    *filesQuery
	Verdicts []fileLink
	PrevURL  string
	NextURL  string
	PageNum  int
}

// handleFiles lists dropped files: clustered by malecule, or one by one when
// asked for a cluster, a search, or files without a verdict, which have yet to
// be given a malecule.
func (s *Server) handleFiles(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query()
	q := &filesQuery{
		url:     v,
		Verdict: strings.TrimSpace(v.Get("verdict")),
		Search:  strings.TrimSpace(v.Get("q")),
		Shape:   v.Get("shape"),
		Window:  windowNamed(v.Get("window")),
		Largest: v.Get("sort") == "largest",
	}
	q.offset, _ = strconv.Atoi(v.Get("offset")) //nolint:errcheck // defaults to 0
	q.offset = max(q.offset, 0)
	q.limit, _ = strconv.Atoi(v.Get("limit")) //nolint:errcheck // defaults to filesPageSize
	if q.limit <= 0 || q.limit > filesPageSizeMax {
		q.limit = filesPageSize
	}
	if q.Shape != "" && q.Shape != store.NoShape {
		if q.Shape = atomdrift.MoleculeShape(q.Shape); q.Shape == "" {
			s.renderNotFound(w, r)
			return
		}
	}

	var err error
	if q.Shape != "" || q.Search != "" || q.Verdict == "pending" {
		err = s.renderFileList(w, r, q)
	} else {
		err = s.renderFileClusters(w, r, q)
	}
	if err != nil {
		klog.Errorf("list files (%s): %v", r.URL.RawQuery, err)
		http.Error(w, "error loading files", http.StatusInternalServerError)
		return
	}
}

func (s *Server) renderFileClusters(w http.ResponseWriter, r *http.Request, q *filesQuery) error {
	f := q.filter()
	if q.Window.Span > 0 {
		f.Since = time.Now().Add(-q.Window.Span)
	}
	clusters, unshaped, err := s.store.ListSampleClusters(r.Context(), f, q.Largest)
	if err != nil {
		return err
	}
	if unshaped > 0 {
		s.triggerReportBackfill()
	}
	hasMore := len(clusters) > q.limit
	clusters = clusters[:min(len(clusters), q.limit)]

	windows := make([]fileLink, 0, len(statsWindows))
	for _, sw := range statsWindows {
		windows = append(windows, fileLink{Name: sw.Name, URL: q.link("window", sw.Name), Current: sw.Name == q.Window.Name})
	}
	type clustersPage struct {
		filesPage

		Clusters []store.SampleCluster
		Windows  []fileLink
		Sorts    []fileLink
		Unshaped int
	}
	s.render(w, http.StatusOK, "clusters.html", clustersPage{
		filesPage: s.filesPage(q, hasMore),
		Clusters:  clusters,
		Windows:   windows,
		Sorts: []fileLink{
			{Name: "newest", URL: q.link("sort", ""), Current: !q.Largest},
			{Name: "largest", URL: q.link("sort", "largest"), Current: q.Largest},
		},
		Unshaped: unshaped,
	})
	return nil
}

func (s *Server) renderFileList(w http.ResponseWriter, r *http.Request, q *filesQuery) error {
	samples, err := s.store.ListSamplesFiltered(r.Context(), q.filter())
	if err != nil {
		return err
	}
	hasMore := len(samples) > q.limit
	samples = samples[:min(len(samples), q.limit)]
	for i := range samples {
		if samples[i].ReportFetchedAt.IsZero() {
			s.triggerReportBackfill()
			break
		}
	}

	var cluster *store.SampleCluster
	if q.Shape != "" && q.Shape != store.NoShape {
		found, _, err := s.store.ListSampleClusters(r.Context(), store.SampleFilter{Shape: q.Shape}, false)
		if err != nil {
			return err
		}
		if len(found) == 0 {
			s.renderNotFound(w, r)
			return nil
		}
		cluster = &found[0]
	}
	type listPage struct {
		filesPage

		Cluster *store.SampleCluster // the malecule's, when the list is of one
		Parts   []atomdrift.MoleculePart
		Samples []store.SampleView
	}
	s.render(w, http.StatusOK, "files.html", listPage{
		filesPage: s.filesPage(q, hasMore),
		Cluster:   cluster,
		Parts:     atomdrift.DescribeMolecule(q.Shape),
		Samples:   samples,
	})
	return nil
}

func (s *Server) filesPage(q *filesQuery, hasMore bool) filesPage {
	p := filesPage{
		basePage: s.base("Files", "files", ""),
		Query:    q,
		Verdicts: []fileLink{{Name: "all", URL: q.link("verdict", ""), Current: q.Verdict == ""}},
		PageNum:  q.offset/q.limit + 1,
	}
	for _, verdict := range []string{"hostile", "suspicious", "benign", "pending"} {
		p.Verdicts = append(p.Verdicts, fileLink{Name: verdict, URL: q.link("verdict", verdict), Current: q.Verdict == verdict})
	}
	if q.offset > 0 {
		p.PrevURL = "/files?" + cloneQueryWithOffset(q.url, q.offset-q.limit).Encode()
	}
	if hasMore {
		p.NextURL = "/files?" + cloneQueryWithOffset(q.url, q.offset+q.limit).Encode()
	}
	return p
}
