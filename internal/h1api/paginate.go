package h1api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/Aero123421/h1ctl/internal/tools"
)

// normalizePaging applies the documented defaults and rejects values the CLI
// should never have let through.
func normalizePaging(pg Paging) (Paging, error) {
	if pg.Number < 0 || pg.Size < 0 || pg.Size > tools.MaxPageSize || pg.MaxItems < 0 {
		return Paging{}, fmt.Errorf("h1api: invalid paging %+v", pg)
	}
	pg.Number = max(pg.Number, 1)
	if pg.Size == 0 {
		pg.Size = tools.DefaultPageSize
		if pg.All {
			pg.Size = tools.MaxPageSize
		}
	}
	if pg.MaxItems == 0 {
		pg.MaxItems = tools.DefaultMaxItems
	}
	pg.MaxItems = min(pg.MaxItems, tools.MaxMaxItems)
	return pg, nil
}

// hasNext prefers an explicit links.next. HackerOne often sends empty links,
// in which case a full page suggests more data; links without a next key
// mean this is the last page.
func hasNext(links map[string]any, items, size int) bool {
	if next, ok := links["next"]; ok {
		s, isString := next.(string)
		return next != nil && (!isString || s != "")
	}
	return len(links) == 0 && items == size
}

func (c *Client) paginate(ctx context.Context, p *plan, pg Paging) (Result, error) {
	pg, err := normalizePaging(pg)
	if err != nil {
		return Result{}, err
	}
	var res Result
	if !pg.All {
		doc, err := c.send(ctx, p, p.pageQuery(pg.Number, pg.Size, ""), &res.Requests)
		if err != nil {
			return res, err
		}
		items, _ := doc.data.([]any)
		res.Data = doc.data
		res.Page = &PageInfo{Number: pg.Number, Size: pg.Size, HasNext: hasNext(doc.links, len(items), pg.Size)}
		return res, nil
	}

	w := walker{scopes: strings.HasSuffix(p.tool.Path, "/structured_scopes"), seen: map[string]bool{}}
	number, cursor := pg.Number, ""
	for {
		doc, err := c.send(ctx, p, p.pageQuery(number, pg.Size, cursor), &res.Requests)
		if err != nil {
			return res, err
		}
		page, ok := doc.data.([]any)
		if doc.data != nil && !ok {
			return res, newAPIError(KindProtocol, p, 0, errors.New("expected a list in the paginated response"))
		}
		more := hasNext(doc.links, len(page), pg.Size)
		// The page that fills the page[number] window may carry no next
		// link even though filter[id__gt] can reach more; one probe settles it.
		if w.scopes && len(page) == pg.Size && (number+1)*pg.Size > tools.ScopesPageWindow {
			more = true
		}
		added := w.add(page)
		res.Page = &PageInfo{Number: number, Size: pg.Size, HasNext: more}

		if len(w.items) >= pg.MaxItems {
			res.Page.HasNext = more || len(w.items) > pg.MaxItems
			w.items = w.items[:pg.MaxItems]
			break
		}
		if !more || added == 0 {
			break
		}
		number++
		// HackerOne serves only the first ScopesPageWindow structured scopes
		// through page[number]. Switch before a page would end past that
		// window (a straddling page could come back short and look like the
		// end); the de-dup absorbs any overlap.
		if w.scopes && number*pg.Size > tools.ScopesPageWindow {
			if !w.haveMax {
				return res, newAPIError(KindProtocol, p, 0,
					errors.New("cannot page past 10,000 structured scopes: no numeric ids to continue from"))
			}
			cursor, number = strconv.FormatInt(w.maxID, 10), 1
		}
	}
	res.Data = w.items
	res.Page.Items = len(w.items)
	if res.Data == nil {
		res.Data = []any{}
	}
	return res, nil
}

// walker accumulates items across pages. For structured scopes it also
// tracks the largest numeric id (the filter[id__gt] cursor) and drops ids it
// has already returned.
type walker struct {
	scopes  bool
	items   []any
	seen    map[string]bool
	maxID   int64
	haveMax bool
}

func (w *walker) add(page []any) (added int) {
	for _, item := range page {
		if w.scopes {
			if id, ok := itemID(item); ok {
				if w.seen[id] {
					continue
				}
				w.seen[id] = true
				if n, err := strconv.ParseInt(id, 10, 64); err == nil && (!w.haveMax || n > w.maxID) {
					w.maxID, w.haveMax = n, true
				}
			}
		}
		w.items = append(w.items, item)
		added++
	}
	return added
}

// itemID returns a resource's id whether it arrived as a JSON string or a
// number.
func itemID(item any) (string, bool) {
	m, ok := item.(map[string]any)
	if !ok {
		return "", false
	}
	switch id := m["id"].(type) {
	case string:
		return id, id != ""
	case json.Number:
		return id.String(), true
	}
	return "", false
}
