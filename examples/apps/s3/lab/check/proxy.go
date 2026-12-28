package main

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/sufield/stave/examples/apps/s3/utils"
)

// answers are what AWS says when it refuses a call. NoSuchBucket is for a
// bucket that was deleted while we were collecting.
var answers = []struct {
	code   string
	status int
}{{"AccessDenied", 403}, {"SlowDown", 503}, {"NoSuchBucket", 404}}

// hidden is the bucket that the list leaves out when it is cut off: the one
// with the problem.
const hidden = "dev-blog-awsgoat-bucket-"

// proxy passes AWS calls on to the emulator, except refused, which it answers
// itself with answers[answer], and Steampipe's list of buckets if cut is set.
type proxy struct {
	address string
	next    http.Handler

	mu      sync.Mutex
	calls   []string // every call seen, once
	refused string
	answer  int
	cut     bool
}

func (p *proxy) set(refused string, answer int, cut bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.refused, p.answer, p.cut = refused, answer, cut
}

func (p *proxy) seen() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.calls)
}

// steampipeList is the name of Steampipe's own list of buckets. The second list,
// of utils/collect_buckets.go, asks for pages.
const steampipeList = "ListBuckets"

// name is the AWS action of r.
func name(r *http.Request, body []byte) string {
	q := r.URL.Query()
	switch {
	case r.Method == http.MethodPost: // STS
		form, _ := url.ParseQuery(string(body))
		return form.Get("Action")
	case r.Method == http.MethodHead:
		return "HeadBucket"
	case q.Has("acl"):
		return "GetBucketAcl"
	case q.Has("policy"):
		return "GetBucketPolicy"
	case q.Has("publicAccessBlock"):
		return "GetPublicAccessBlock"
	case q.Has("ownershipControls"):
		return "GetBucketOwnershipControls"
	case r.URL.Path == "/" && q.Has("max-buckets"):
		return steampipeList + " (in pages)"
	case r.URL.Path == "/":
		return steampipeList
	}
	return r.Method + r.URL.String() // a new one: checkRefused reports it as not named
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	call := name(r, body)
	p.mu.Lock()
	if !slices.Contains(p.calls, call) {
		p.calls = append(p.calls, call)
	}
	refuse, answer, cut := call == p.refused, answers[p.answer], p.cut && call == steampipeList
	p.mu.Unlock()
	switch {
	case cut:
		p.firstPage(w, r)
	case refuse:
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(answer.status)
		e := fmt.Sprintf(`<Error><Code>%s</Code><Message>refused by make check-lab</Message></Error>`, answer.code)
		if r.Method == http.MethodPost { // STS wraps it
			e = "<ErrorResponse>" + e + "</ErrorResponse>"
		}
		io.WriteString(w, e)
	default:
		p.next.ServeHTTP(w, r)
	}
}

var bucket = regexp.MustCompile(`(?s)<Bucket>.*?</Bucket>`)

// firstPage answers the list of buckets as S3 does when it is long: without the
// hidden bucket, and with a token for the next page.
func (p *proxy) firstPage(w http.ResponseWriter, r *http.Request) {
	whole := httptest.NewRecorder()
	p.next.ServeHTTP(whole, r)
	body := bucket.ReplaceAllStringFunc(whole.Body.String(), func(b string) string {
		if strings.Contains(b, hidden) {
			return ""
		}
		return b
	})
	body = strings.Replace(body, "</ListAllMyBucketsResult>", "<ContinuationToken>page-2</ContinuationToken></ListAllMyBucketsResult>", 1)
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(whole.Code)
	io.WriteString(w, body)
}

// listen starts a proxy to the emulator at conn, inside the lab only.
func listen(conn utils.Connection) (p *proxy, stop func() error, err error) {
	emulator, err := url.Parse(conn.Endpoint)
	if err != nil {
		return nil, nil, err
	}
	client, err := conn.HTTPClient()
	if err != nil {
		return nil, nil, err
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	p = &proxy{address: "http://" + l.Addr().String(), next: &httputil.ReverseProxy{
		Transport: client.Transport,
		ErrorLog:  log.New(io.Discard, "", 0), // calls that Steampipe gave up on after the refused one
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(emulator)
			r.Out.Host = r.In.Host // the signature covers it
		},
	}}
	go http.Serve(l, p)
	return p, l.Close, nil
}
