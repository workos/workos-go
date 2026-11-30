// @oagen-ignore-file

package workos_test

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	workos "github.com/workos/workos-go/v10"
)

type cursorTransport func(*http.Request) (*http.Response, error)

func (transport cursorTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func TestListContinuesFromBeforeCursor(t *testing.T) {
	requests := 0
	transport := cursorTransport(func(request *http.Request) (*http.Response, error) {
		requests++
		query := request.URL.Query()
		status := http.StatusOK
		body := `{"data":[{"id":"org_1","name":"First"}],"list_metadata":{"after":"cursor_1"}}`
		switch requests {
		case 1:
			if query.Get("before") != "initial" || query.Has("after") {
				t.Fatalf("unexpected initial query: %v", query)
			}
		case 2:
			body = `{"data":[{"id":"org_2","name":"Second"}],"list_metadata":{"after":null}}`
			if query.Has("before") && query.Has("after") {
				status = http.StatusBadRequest
				body = `{"message":"before and after are mutually exclusive"}`
			} else if query.Has("before") || query.Get("after") != "cursor_1" {
				t.Fatalf("unexpected continuation query: %v", query)
			}
		default:
			t.Fatalf("unexpected request: %v", query)
		}
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	client := workos.NewClient("sk_test", workos.WithHTTPClient(&http.Client{Transport: transport}))
	before := "initial"
	iterator := client.Organizations().List(context.Background(), &workos.OrganizationsListParams{
		PaginationParams: workos.PaginationParams{Before: &before},
	})
	var ids []string
	for iterator.Next() {
		ids = append(ids, iterator.Current().ID)
	}
	if iterator.Err() != nil || len(ids) != 2 || ids[0] != "org_1" || ids[1] != "org_2" || requests != 2 {
		t.Fatalf("expected two organizations, got %v after %d requests (error: %v)", ids, requests, iterator.Err())
	}
}
