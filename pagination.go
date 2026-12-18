// @oagen-ignore-file

package workos

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
)

type listResponse[T any] struct {
	Data         []T          `json:"data"`
	ListMetadata listMetadata `json:"list_metadata"`
}

type listMetadata struct {
	Before *string `json:"before"`
	After  *string `json:"after"`
}

// Page is one page of results from a list endpoint.
type Page[T any] struct {
	// Data contains the items in the page.
	Data []T
	// Before is the cursor for the previous page. It is nil when the API
	// returns no cursor.
	Before *string
	// After is the cursor for the next page. It is nil when the API returns
	// no cursor.
	After *string
}

// Iterator provides auto-pagination over list endpoints.
//
// Example usage:
//
//	iter := client.UserManagement().List(ctx, &workos.UserManagementListParams{})
//	for iter.Next() {
//	    user := iter.Current()
//	    fmt.Println(user.Email)
//	}
//	if err := iter.Err(); err != nil {
//	    log.Fatal(err)
//	}
type Iterator[T any] struct {
	cur      *T
	items    []T
	err      error
	ctx      context.Context
	client   *Client
	method   string
	path     string
	params   any
	cursor   string
	dataPath string
	defaults map[string]string
	opts     []RequestOption
	after    *string
	done     bool
	index    int
}

func newIterator[T any](
	ctx context.Context,
	client *Client,
	method string,
	path string,
	params any,
	cursor string,
	dataPath string,
	opts []RequestOption,
	defaults map[string]string,
) *Iterator[T] {
	return &Iterator[T]{
		ctx:      ctx,
		client:   client,
		method:   method,
		path:     path,
		params:   params,
		cursor:   cursor,
		dataPath: dataPath,
		defaults: defaults,
		opts:     opts,
	}
}

// Next advances the iterator. Returns false when done or on error.
func (it *Iterator[T]) Next() bool {
	if it.err != nil || it.done {
		return false
	}

	// Return next item from current page
	if it.index < len(it.items) {
		it.cur = &it.items[it.index]
		it.index++
		return true
	}

	// Fetch next page
	if it.after == nil && it.index > 0 {
		it.done = true
		return false
	}

	page, err := it.fetchPage(it.after)
	if err != nil {
		it.err = err
		return false
	}

	it.items = page.Data
	it.index = 0
	it.after = page.ListMetadata.After

	if len(it.items) == 0 {
		it.done = true
		return false
	}

	it.cur = &it.items[it.index]
	it.index++
	return true
}

// Current returns the current item.
func (it *Iterator[T]) Current() *T {
	return it.cur
}

// Err returns any error from the last page fetch.
func (it *Iterator[T]) Err() error {
	return it.err
}

// Cursor returns the current pagination cursor, which can be used to resume
// iteration across process restarts by passing it as the "after" parameter.
func (it *Iterator[T]) Cursor() *string {
	return it.after
}

// FirstPage gets one page and returns its items with the Before and After
// cursors. Use it to control pagination yourself, for example to show
// "Previous" and "Next" links.
//
// The list parameters select the page. To get an adjacent page, make a new
// list call with a cursor from this page as the "before" or "after" parameter.
//
// FirstPage sends one request for each call. It does not change the position
// of the iterator or the result of Err.
//
// Example usage:
//
//	page, err := client.Organizations().List(ctx, &workos.OrganizationsListParams{}).FirstPage()
//	if err != nil {
//	    log.Fatal(err)
//	}
//	for _, org := range page.Data {
//	    fmt.Println(org.Name)
//	}
func (it *Iterator[T]) FirstPage() (*Page[T], error) {
	page, err := it.fetchPage(nil)
	if err != nil {
		return nil, err
	}

	return &Page[T]{
		Data:   page.Data,
		Before: page.ListMetadata.Before,
		After:  page.ListMetadata.After,
	}, nil
}

// fetchPage requests one page. A nil after cursor requests the page that the
// list parameters select.
func (it *Iterator[T]) fetchPage(after *string) (*listResponse[T], error) {
	params := withCursorAndDefaults(it.params, it.cursor, after, it.defaults)

	var rawResp json.RawMessage
	if _, err := it.client.request(it.ctx, it.method, it.path, params, nil, &rawResp, it.opts); err != nil {
		return nil, err
	}

	var page listResponse[T]
	if err := json.Unmarshal(rawResp, &page); err != nil {
		return nil, fmt.Errorf("workos: failed to decode page: %w", err)
	}

	return &page, nil
}

func withCursorAndDefaults(params any, cursor string, after *string, defaults map[string]string) any {
	values, err := encodeQuery(params)
	if err != nil {
		if after != nil && cursor != "" {
			v := url.Values{}
			v.Set(cursor, *after)
			return v
		}
		return params
	}
	if values == nil {
		values = url.Values{}
	}
	// Apply spec-level defaults for params the caller hasn't set.
	for k, v := range defaults {
		if values.Get(k) == "" {
			values.Set(k, v)
		}
	}
	if after != nil && cursor != "" {
		// The continuation cursor replaces the initial before cursor.
		values.Del("before")
		values.Set(cursor, *after)
	}
	return values
}
