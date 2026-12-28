package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"

	"github.com/sufield/stave/examples/apps/iam/lab"
	"github.com/sufield/stave/examples/apps/iam/utils"
)

// cutLists are the lists of which Steampipe reads only the first page, and the
// user or group of lab/scenarios/cut-lists.tf whose list has two items.
var cutLists = []struct{ action, owner string }{
	{"ListGroupsForUser", "user/cut-lists-groups"},
	{"ListUserPolicies", "user/cut-lists-inline"},
	{"ListAttachedUserPolicies", "user/cut-lists-attached"},
	{"ListGroupPolicies", "group/cut-lists-group-inline"},
	{"ListAttachedGroupPolicies", "group/cut-lists-group-attached"},
}

var member = regexp.MustCompile(`(?s)<member\b.*?</member>`)

// firstPage answers a list call as AWS does when the list is long: without the
// item that opens the path, and saying that there is another page.
func (p *proxy) firstPage(w http.ResponseWriter, r *http.Request) {
	whole := httptest.NewRecorder()
	p.next.ServeHTTP(whole, r)
	body := whole.Body.String()
	if len(member.FindAllString(body, -1)) > 1 {
		body = member.ReplaceAllStringFunc(body, func(m string) string {
			if strings.Contains(m, "opens") {
				return ""
			}
			return m
		})
		body = strings.Replace(body, "<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated><Marker>page-2</Marker>", 1)
	}
	w.Header().Set("Content-Type", "text/xml")
	w.WriteHeader(whole.Code)
	io.WriteString(w, body)
}

// checkCut cuts each of cutLists off, one at a time. Every run must fail, name
// the user or group and leave no file. It returns the runs that did not.
func checkCut(ctx context.Context, ps utils.Settings, ls lab.Settings, conn utils.Connection) (wrong []string, err error) {
	err = behindProxy(ctx, ps, ls, conn, "cut-lists", func(p *proxy, run runner) error {
		problems, _, err := run()
		if err != nil || problems != len(cutLists) {
			return fmt.Errorf("with whole lists: %d problems, want %d: %w", problems, len(cutLists), err)
		}
		for _, l := range cutLists {
			p.mu.Lock()
			p.cut = l.action
			p.mu.Unlock()
			problems, left, err := run()
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err == nil || !strings.Contains(err.Error(), l.owner+" ") || len(left) > 0 {
				wrong = append(wrong, fmt.Sprintf("%s cut off: %d of %d problems, error %v, files %v", l.action, problems, len(cutLists), err, left))
			}
		}
		return nil
	})
	return wrong, err
}
