// @oagen-ignore-file

package workos_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/workos/workos-go/v12"
)

func TestIterator_MultiPage(t *testing.T) {
	var requestCount atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		page := requestCount.Add(1)
		if page == 1 {
			w.Write([]byte(`{"data":[{"id":"org_1","name":"Org One"}],"list_metadata":{"before":null,"after":"cursor_1"}}`))
		} else {
			w.Write([]byte(`{"data":[{"id":"org_2","name":"Org Two"}],"list_metadata":{"before":"cursor_1","after":null}}`))
		}
	}))
	defer server.Close()

	client := workos.NewClient("sk_test", workos.WithBaseURL(server.URL))
	iter := client.Organizations().List(context.Background(), &workos.OrganizationsListParams{})

	var items []string
	for iter.Next() {
		items = append(items, iter.Current().ID)
	}
	require.NoError(t, iter.Err())
	require.Equal(t, []string{"org_1", "org_2"}, items)
	require.Equal(t, int32(2), requestCount.Load(), "expected exactly 2 page requests")
}

func TestIterator_Empty(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"data":[],"list_metadata":{"before":null,"after":null}}`))
	}))
	defer server.Close()

	client := workos.NewClient("sk_test", workos.WithBaseURL(server.URL))
	iter := client.Organizations().List(context.Background(), &workos.OrganizationsListParams{})

	require.False(t, iter.Next())
	require.NoError(t, iter.Err())
}

func TestIterator_FirstPage(t *testing.T) {
	queries := make(chan url.Values, 8)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries <- r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"data":[{"id":"org_1","name":"Org One"},{"id":"org_2","name":"Org Two"}],"list_metadata":{"before":"cursor_before","after":"cursor_after"}}`))
	}))
	defer server.Close()

	client := workos.NewClient("sk_test", workos.WithBaseURL(server.URL))
	before, limit := "org_3", 2
	page, err := client.Organizations().List(context.Background(), &workos.OrganizationsListParams{
		PaginationParams: workos.PaginationParams{Before: &before, Limit: &limit},
	}).FirstPage()

	require.NoError(t, err)
	require.Len(t, page.Data, 2)
	require.Equal(t, "org_1", page.Data[0].ID)
	require.Equal(t, "org_2", page.Data[1].ID)
	require.NotNil(t, page.Before)
	require.Equal(t, "cursor_before", *page.Before)
	require.NotNil(t, page.After)
	require.Equal(t, "cursor_after", *page.After)

	query := <-queries
	require.Equal(t, "org_3", query.Get("before"))
	require.Equal(t, "2", query.Get("limit"))
	require.Equal(t, "desc", query.Get("order"), "expected the default order")
	require.False(t, query.Has("after"))
	require.Empty(t, queries, "expected exactly 1 page request")
}

func TestIterator_FirstPage_NoCursors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"data":[],"list_metadata":{"before":null,"after":null}}`))
	}))
	defer server.Close()

	client := workos.NewClient("sk_test", workos.WithBaseURL(server.URL))
	page, err := client.Organizations().List(context.Background(), &workos.OrganizationsListParams{}).FirstPage()

	require.NoError(t, err)
	require.Empty(t, page.Data)
	require.Nil(t, page.Before)
	require.Nil(t, page.After)
}

func TestIterator_FirstPage_KeepsPosition(t *testing.T) {
	var requestCount atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("after") == "cursor_1" {
			w.Write([]byte(`{"data":[{"id":"org_2","name":"Org Two"}],"list_metadata":{"before":"cursor_1","after":null}}`))
			return
		}
		w.Write([]byte(`{"data":[{"id":"org_1","name":"Org One"}],"list_metadata":{"before":null,"after":"cursor_1"}}`))
	}))
	defer server.Close()

	client := workos.NewClient("sk_test", workos.WithBaseURL(server.URL))
	iter := client.Organizations().List(context.Background(), &workos.OrganizationsListParams{})

	require.True(t, iter.Next())
	items := []string{iter.Current().ID}

	page, err := iter.FirstPage()
	require.NoError(t, err)
	require.Len(t, page.Data, 1)
	require.Equal(t, "org_1", page.Data[0].ID)

	for iter.Next() {
		items = append(items, iter.Current().ID)
	}
	require.NoError(t, iter.Err())
	require.Equal(t, []string{"org_1", "org_2"}, items)

	// The iterator is at the end. FirstPage returns the first page again.
	page, err = iter.FirstPage()
	require.NoError(t, err)
	require.Len(t, page.Data, 1)
	require.Equal(t, "org_1", page.Data[0].ID)
	require.NotNil(t, page.After)
	require.Equal(t, "cursor_1", *page.After)
	require.Equal(t, int32(4), requestCount.Load(), "expected 2 iterator requests and 2 FirstPage requests")
}

func TestIterator_FirstPage_Error(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"message":"Not found"}`))
	}))
	defer server.Close()

	client := workos.NewClient("sk_test", workos.WithBaseURL(server.URL))
	iter := client.Organizations().List(context.Background(), &workos.OrganizationsListParams{})
	page, err := iter.FirstPage()

	var notFound *workos.NotFoundError
	require.ErrorAs(t, err, &notFound)
	require.Nil(t, page)
	require.NoError(t, iter.Err(), "expected FirstPage to keep the iterator error unchanged")
}

func TestIterator_FirstPage_DecodeError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"data":"not a list"}`))
	}))
	defer server.Close()

	client := workos.NewClient("sk_test", workos.WithBaseURL(server.URL))
	page, err := client.Organizations().List(context.Background(), &workos.OrganizationsListParams{}).FirstPage()

	require.ErrorContains(t, err, "failed to decode page")
	require.Nil(t, page)
}
