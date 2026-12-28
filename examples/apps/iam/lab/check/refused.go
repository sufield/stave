package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/sufield/stave/examples/apps/iam/lab"
	"github.com/sufield/stave/examples/apps/iam/pipeline"
	"github.com/sufield/stave/examples/apps/iam/utils"
)

// answers are what AWS says when it refuses a call. NoSuchEntity is for a user
// or role that was deleted while we were collecting.
var answers = []struct {
	code   string
	status int
}{{"AccessDenied", 403}, {"Throttling", 400}, {"NoSuchEntity", 404}}

// proxy passes AWS calls on to the emulator, except refused, which it answers
// itself with answers[answer], and cut, whose list it cuts off after one page.
type proxy struct {
	mu      sync.Mutex
	calls   []string // every action seen, once
	refused string
	answer  int
	cut     string
	next    http.Handler
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	form, _ := url.ParseQuery(string(body))
	action := form.Get("Action")
	p.mu.Lock()
	if !slices.Contains(p.calls, action) {
		p.calls = append(p.calls, action)
	}
	refuse, answer, cut := action == p.refused, answers[p.answer], action == p.cut
	p.mu.Unlock()
	if cut {
		p.firstPage(w, r)
		return
	}
	if !refuse {
		p.next.ServeHTTP(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/xml")
	w.WriteHeader(answer.status)
	fmt.Fprintf(w, `<ErrorResponse><Error><Type>Sender</Type><Code>%s</Code><Message>refused by make check-labs</Message></Error></ErrorResponse>`, answer.code)
}

// checkRefused refuses each AWS call of a run, one at a time, in each way.
// Every run must fail, name the call and leave no file: a refused call must
// never read as "there is none". It returns the number of calls refused, and
// the runs that did not fail like that.
func checkRefused(ctx context.Context, ps utils.Settings, ls lab.Settings, conn utils.Connection) (calls int, wrong []string, err error) {
	err = behindProxy(ctx, ps, ls, conn, "refused-calls", func(p *proxy, run runner) error {
		if _, _, err := run(); err != nil {
			return fmt.Errorf("with no call refused: %w", err)
		}
		all := slices.Clone(p.calls)
		calls = len(all)
		for _, action := range all {
			for i, answer := range answers {
				p.mu.Lock()
				p.refused, p.answer = action, i
				p.mu.Unlock()
				_, left, err := run()
				if ctx.Err() != nil {
					return ctx.Err()
				}
				// A boundary that is not found is a missing policy, which transform refuses.
				named := err != nil && (strings.Contains(err.Error(), action) || strings.Contains(err.Error(), "E_POLICY_NOT_IN_INPUT"))
				if !named || len(left) > 0 {
					wrong = append(wrong, fmt.Sprintf("%s %s: error %v, files %v", action, answer.code, err, left))
				}
			}
		}
		return nil
	})
	return calls, wrong, err
}

// runner runs the pipeline. It returns the number of problems found, and the
// files left.
type runner func() (problems int, left []string, err error)

// behindProxy sets the scenario up, calls test with a proxy between the
// pipeline and the emulator, and removes the scenario.
func behindProxy(ctx context.Context, ps utils.Settings, ls lab.Settings, conn utils.Connection, scenario string, test func(*proxy, runner) error) (err error) {
	client, err := conn.Client()
	if err != nil {
		return err
	}
	destroy, err := lab.Deploy(ctx, lab.Lab{Name: scenario}, conn, client, ls)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, destroy()) }()

	emulator, err := url.Parse(conn.Endpoint)
	if err != nil {
		return err
	}
	p := &proxy{next: &httputil.ReverseProxy{
		Transport: client.Options().HTTPClient.(*http.Client).Transport, // it trusts the emulator's CA
		ErrorLog:  log.New(io.Discard, "", 0),                           // calls that Steampipe gave up on after the refused one
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(emulator)
			r.Out.Host = r.In.Host // the signature covers it
		},
	}}
	listener, err := net.Listen("tcp", "127.0.0.1:0") // inside the lab only
	if err != nil {
		return err
	}
	defer listener.Close()
	go http.Serve(listener, p)
	conn.Endpoint = "http://" + listener.Addr().String()

	db := filepath.Join(ls.Out, scenario+".db")
	defer os.Remove(db)
	return test(p, func() (int, []string, error) {
		if err := os.Remove(db); err != nil && !errors.Is(err, os.ErrNotExist) {
			return 0, nil, err
		}
		findings, err := pipeline.Run(ctx, ps, conn, db)
		left, _ := filepath.Glob(db + "*")
		return len(findings), left, err
	})
}
