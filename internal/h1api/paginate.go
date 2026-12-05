package h1api

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/Aero123421/h1ctl/internal/tools"
)

// normalizePaging applies the documented defaults and rejects values the CLI
// should never have let through.
func normalizePaging(t tools.Tool, pg Paging) (Paging, error) {
	maxSize := t.EffectiveMaxPageSize()
	if pg.Number < 0 || pg.Size < 0 || pg.Size > maxSize || pg.MaxItems < 0 || (pg.All && pg.Number > 1) {
		return Paging{}, fmt.Errorf("h1api: invalid paging %+v", pg)
	}
	pg.Number = max(pg.Number, 1)
	if pg.MaxItems == 0 {
		pg.MaxItems = tools.DefaultMaxItems
	}
	pg.MaxItems = min(pg.MaxItems, tools.MaxMaxItems)
	if pg.Size == 0 {
		if pg.All {
			pg.Size = min(maxSize, pg.MaxItems)
		} else {
			pg.Size = min(tools.DefaultPageSize, maxSize)
		}
	}
	return pg, nil
}

// nextLink extracts links["next"] whether HackerOne sent a string or a
// JSON:API link object {"href": "..."}. explicit is true whenever the "next"
// key is present (including null or empty, which explicitly ends paging).
func nextLink(links map[string]any) (href string, explicit bool) {
	raw, ok := links["next"]
	if !ok {
		return "", false
	}
	switch v := raw.(type) {
	case nil:
		return "", true
	case string:
		return strings.TrimSpace(v), true
	case map[string]any:
		s, _ := v["href"].(string)
		return strings.TrimSpace(s), true
	default:
		return "", true
	}
}

// hasNext prefers an explicit links.next. Some endpoints (hacktivity) omit
// links.next even while further pages exist; others send empty links, in which
// case a full page suggests more data, while non-empty links without next mean
// the last page.
func hasNext(t tools.Tool, links map[string]any, items, size int) bool {
	if href, explicit := nextLink(links); explicit {
		return href != ""
	}
	if t.OmitNextLink {
		return items > 0
	}
	return len(links) == 0 && items == size
}

// nextPageQuery parses an untrusted links.next URL, verifies it stays on the
// same origin and endpoint path (preventing SSRF, credential leakage, and
// cross-endpoint permission bypasses), and merges only pagination parameters
// onto a clone of baseQuery.
func nextPageQuery(baseURL, expectedPath string, baseQuery url.Values, rawNext string, defaultSize, maxSize int) (url.Values, int, bool, error) {
	u, err := url.Parse(rawNext)
	if err != nil || u.Opaque != "" || u.User != nil {
		return nil, 0, false, errors.New("invalid links.next URL in paginated response")
	}
	if u.Scheme != "" || u.Host != "" {
		bu, berr := url.Parse(baseURL)
		if berr != nil || !strings.EqualFold(u.Scheme, bu.Scheme) || normalizedHost(u) != normalizedHost(bu) {
			return nil, 0, false, errors.New("links.next points to a different origin")
		}
	}
	if u.Path != "" && u.EscapedPath() != expectedPath {
		return nil, 0, false, errors.New("links.next points to a different endpoint path")
	}
	parsed, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, 0, false, errors.New("malformed query in links.next URL")
	}

	q := make(url.Values, len(baseQuery)+4)
	for k, v := range baseQuery {
		q[k] = append([]string(nil), v...)
	}
	allowed := []string{"page[number]", "page[size]", "page[cursor]", "page[after]", "page[before]"}
	for _, k := range allowed {
		if vals, ok := parsed[k]; ok && len(vals) > 0 && vals[0] != "" {
			q.Set(k, vals[0])
		}
	}
	usedCursor := q.Has("page[cursor]") || q.Has("page[after]") || q.Has("page[before]")
	if usedCursor {
		q.Del("page[number]")
	}
	reqSize := defaultSize
	if rawSz := q.Get("page[size]"); rawSz != "" {
		n, err := strconv.Atoi(rawSz)
		if err != nil || n < 1 || n > maxSize {
			return nil, 0, false, fmt.Errorf("links.next has invalid page[size] %q", rawSz)
		}
		reqSize = n
	} else {
		q.Set("page[size]", strconv.Itoa(defaultSize))
	}
	if !usedCursor && !q.Has("page[number]") {
		return nil, 0, false, errors.New("links.next carries no pagination cursor or page number")
	}
	return q, reqSize, usedCursor, nil
}

func normalizedHost(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (strings.EqualFold(u.Scheme, "https") && port == "443") ||
		(strings.EqualFold(u.Scheme, "http") && port == "80") {
		port = ""
	}
	if port != "" {
		return host + ":" + port
	}
	return host
}

const (
	// Bounds how many duplicate-only pages with fresh explicit links.next URLs
	// --all will traverse without observing a new item, protecting against
	// broken or adversarial servers that emit unbounded distinct next links.
	maxConsecutiveDuplicatePages = 10
	maxTotalDuplicatePages       = 100
)

func (c *Client) paginate(ctx context.Context, p *plan, pg Paging) (Result, error) {
	pg, err := normalizePaging(p.tool, pg)
	if err != nil {
		return Result{}, err
	}
	var res Result
	if !pg.All {
		doc, err := c.send(ctx, p, p.pageQuery(pg.Number, pg.Size, ""), &res.Requests)
		if err != nil {
			return res, err
		}
		items, ok := doc.data.([]any)
		if doc.data != nil && !ok {
			return res, newAPIError(KindProtocol, p, doc.status, errors.New("expected a list in the paginated response"))
		}
		res.Data = doc.data
		res.Page = &PageInfo{Number: pg.Number, Size: pg.Size, HasNext: hasNext(p.tool, doc.links, len(items), pg.Size)}
		return res, nil
	}

	scopes := strings.HasSuffix(p.tool.Path, "/structured_scopes")
	w := walker{scopes: scopes, seen: map[string]bool{}}
	seenQueries := map[string]bool{}

	q := p.pageQuery(pg.Number, pg.Size, "")
	reqSize := pg.Size
	number := pg.Number
	pagesFetched := 0
	inCursor := false
	cursorID := int64(0)
	catchUp := false
	followedExplicitNext := false
	consecutiveDuplicatePages := 0
	totalDuplicatePages := 0
	var prevIDLessHash [32]byte
	havePrevIDLess := false

	for {
		seenQueries[q.Encode()] = true
		doc, err := c.send(ctx, p, q, &res.Requests)
		if err != nil {
			return res, err
		}
		page, ok := doc.data.([]any)
		if doc.data != nil && !ok {
			return res, newAPIError(KindProtocol, p, doc.status, errors.New("expected a list in the paginated response"))
		}
		pagesFetched++

		if len(page) == 0 {
			res.Page = &PageInfo{Number: pagesFetched, Size: reqSize, HasNext: false}
			break
		}
		// Only apply ID-less page-hash repeat detection when advancing without
		// a validated links.next (e.g. OmitNextLink or fallback page[number]++).
		// When a server advances via explicit links.next (already guarded by
		// seenQueries), distinct ID-less items such as equal-amount payouts can
		// legitimately produce identical page payloads.
		if !pageHasAnyID(page) {
			h := pageHash(page)
			if havePrevIDLess && h == prevIDLessHash && !followedExplicitNext {
				res.Page = &PageInfo{Number: pagesFetched, Size: reqSize, HasNext: false}
				break
			}
			prevIDLessHash, havePrevIDLess = h, true
		}

		added, pageMaxID, pageHasMax := w.add(page)
		nextHref, explicitNext := nextLink(doc.links)
		hasExplicitNext := !inCursor && explicitNext && nextHref != ""
		var more bool
		if inCursor {
			switch {
			case explicitNext && nextHref != "":
				more = pageHasMax && pageMaxID > cursorID
			case explicitNext && nextHref == "":
				more = false
			default:
				more = len(page) >= reqSize && pageHasMax && pageMaxID > cursorID
			}
		} else {
			more = hasNext(p.tool, doc.links, len(page), reqSize)
			// The page that fills the page[number] window may carry no next
			// link even though filter[id__gt] can reach more; one probe settles it.
			if scopes && len(page) == reqSize && (number+1)*reqSize > tools.ScopesPageWindow {
				more = true
			}
		}
		res.Page = &PageInfo{Number: pagesFetched, Size: reqSize, HasNext: more}

		if len(w.items) >= pg.MaxItems {
			res.Page.HasNext = more || len(w.items) > pg.MaxItems
			w.items = w.items[:pg.MaxItems]
			break
		}
		if !more {
			res.Page.HasNext = false
			break
		}
		if added > 0 {
			consecutiveDuplicatePages = 0
		} else if !catchUp {
			// Without an explicit next link, speculative pagination stops as
			// soon as a page yields no new items. When an explicit links.next
			// is present, defer termination until nextPageQuery validates it
			// and seenQueries checks whether it is an unvisited page.
			if !hasExplicitNext {
				res.Page.HasNext = false
				break
			}
			consecutiveDuplicatePages++
			totalDuplicatePages++
		}
		if catchUp && (!pageHasMax || pageMaxID <= cursorID) {
			res.Page.HasNext = false
			break
		}

		var nextQ url.Values
		if inCursor {
			cursorID = pageMaxID
			nextQ = p.pageQuery(1, pg.Size, strconv.FormatInt(cursorID, 10))
			reqSize = pg.Size
			followedExplicitNext = false
		} else if scopes && (number+1)*pg.Size > tools.ScopesPageWindow {
			if !w.haveMax {
				return res, newAPIError(KindProtocol, p, doc.status,
					errors.New("cannot page past 9,999 structured scopes: no numeric ids to continue from"))
			}
			inCursor = true
			if w.nonMonotonic {
				cursorID, catchUp = 0, true
			} else {
				cursorID, catchUp = w.maxID, false
			}
			nextQ = p.pageQuery(1, pg.Size, strconv.FormatInt(cursorID, 10))
			reqSize = pg.Size
			followedExplicitNext = false
		} else if hasExplicitNext {
			nq, nsz, ucur, qerr := nextPageQuery(c.base, p.path, p.query, nextHref, pg.Size, p.tool.EffectiveMaxPageSize())
			if qerr != nil {
				return res, newAPIError(KindProtocol, p, doc.status, qerr)
			}
			if scopes && !ucur {
				if n, nerr := strconv.Atoi(nq.Get("page[number]")); nerr == nil && n*nsz > tools.ScopesPageWindow {
					if !w.haveMax {
						return res, newAPIError(KindProtocol, p, doc.status,
							errors.New("cannot page past 9,999 structured scopes: no numeric ids to continue from"))
					}
					inCursor = true
					if w.nonMonotonic {
						cursorID, catchUp = 0, true
					} else {
						cursorID, catchUp = w.maxID, false
					}
					nextQ = p.pageQuery(1, pg.Size, strconv.FormatInt(cursorID, 10))
					reqSize = pg.Size
					followedExplicitNext = false
				} else {
					nextQ, reqSize, followedExplicitNext = nq, nsz, true
					if n > 0 {
						number = n
					} else {
						number++
					}
				}
			} else {
				nextQ, reqSize, followedExplicitNext = nq, nsz, true
				if n, nerr := strconv.Atoi(nq.Get("page[number]")); nerr == nil && n > 0 {
					number = n
				} else {
					number++
				}
			}
		} else {
			number++
			nextQ = p.pageQuery(number, pg.Size, "")
			reqSize = pg.Size
			followedExplicitNext = false
		}

		if seenQueries[nextQ.Encode()] {
			res.Page.HasNext = false
			break
		}
		if added == 0 && !catchUp && (consecutiveDuplicatePages >= maxConsecutiveDuplicatePages || totalDuplicatePages >= maxTotalDuplicatePages) {
			// Server kept advertising unvisited links.next without any new
			// items; stop cleanly and preserve HasNext=true to signal that
			// pagination hit the duplicate-page safety cap.
			break
		}
		q = nextQ
	}
	res.Data = w.items
	res.Page.Items = len(w.items)
	if res.Data == nil {
		res.Data = []any{}
	}
	return res, nil
}

// walker accumulates items across pages, deduplicating resources by (type, id)
// when present and tracking the structured-scope ID progression for keyset
// pagination past ScopesPageWindow.
type walker struct {
	scopes       bool
	items        []any
	seen         map[string]bool
	maxID        int64
	haveMax      bool
	prevID       int64
	havePrev     bool
	nonMonotonic bool
}

func (w *walker) add(page []any) (added int, pageMaxID int64, pageHasMax bool) {
	for _, item := range page {
		if key, id, ok := itemKey(item); ok {
			if n, err := strconv.ParseInt(id, 10, 64); err == nil {
				if !pageHasMax || n > pageMaxID {
					pageMaxID, pageHasMax = n, true
				}
				if w.scopes {
					if w.havePrev && n < w.prevID {
						w.nonMonotonic = true
					}
					w.prevID, w.havePrev = n, true
					if !w.haveMax || n > w.maxID {
						w.maxID, w.haveMax = n, true
					}
				}
			}
			if w.seen[key] {
				continue
			}
			w.seen[key] = true
		}
		w.items = append(w.items, item)
		added++
	}
	return added, pageMaxID, pageHasMax
}

// itemKey returns a deduplication key ("<type>\x00<id>") and raw id whether
// the id arrived as a JSON string or number. Including type prevents false
// collisions across polymorphic resources (e.g. payments.earnings).
func itemKey(item any) (key, id string, ok bool) {
	m, isMap := item.(map[string]any)
	if !isMap {
		return "", "", false
	}
	switch v := m["id"].(type) {
	case string:
		id = v
	case json.Number:
		id = v.String()
	}
	if id == "" {
		return "", "", false
	}
	typ, _ := m["type"].(string)
	return typ + "\x00" + id, id, true
}

func pageHasAnyID(page []any) bool {
	for _, item := range page {
		if _, _, ok := itemKey(item); ok {
			return true
		}
	}
	return false
}

func pageHash(page []any) [32]byte {
	b, _ := json.Marshal(page)
	return sha256.Sum256(b)
}
