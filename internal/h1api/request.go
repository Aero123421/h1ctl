package h1api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Aero123421/h1ctl/internal/tools"
)

// Call is one tool invocation with already-validated inputs.
type Call struct {
	Tool tools.Tool
	// Path maps placeholders ("handle", "id", "attachment_id") to values.
	Path map[string]string
	// Query holds tool query parameters by API name ("queryString", "sort").
	Query url.Values
	// Body is the complete JSON:API request document for JSON write tools.
	// PreviewCall accepts a call without it; Execute does not.
	Body []byte
	// Upload is the file for intents.attach. PreviewCall accepts a nil
	// Upload or one without Content and never reads the file; Execute needs
	// both.
	Upload *Upload
	Page   Paging
	// BeforeRequest, when non-nil, is called right before each HTTP attempt
	// (including 429 retries and subsequent pages). Returning a non-nil error
	// aborts the call before sending the request.
	BeforeRequest func(context.Context) error
}

// Upload is a file sent as multipart/form-data.
type Upload struct {
	FileName    string        // base name sent to HackerOne
	Content     io.ReadSeeker // rewound before each attempt
	Size        int64
	ContentType string // optional; detected from extension/content when empty
}

// Paging selects which page(s) of a paginated tool to fetch.
type Paging struct {
	Number   int  // 1-based; 0 means 1
	Size     int  // 1..100; 0 means tools.DefaultPageSize (tools.MaxPageSize with All)
	All      bool // follow pages until exhausted or MaxItems
	MaxItems int  // cap for All; 0 means tools.DefaultMaxItems; never above tools.MaxMaxItems
}

// Preview describes what Execute would send, without credentials.
type Preview struct {
	Method string `json:"method"`
	URL    string `json:"url"`
	Body   any    `json:"body,omitempty"`
}

// plan is a Call resolved against the registry: everything needed to build
// the HTTP request except pagination, which varies per page.
type plan struct {
	tool          tools.Tool
	path          string     // escaped request path
	query         url.Values // tool query parameters
	body          []byte     // JSON document, nil when the tool sends none
	upload        *Upload
	fileField     string // multipart form field for uploads
	beforeRequest func(context.Context) error
}

var placeholder = regexp.MustCompile(`\{([a-z_]+)\}`)

// newPlan checks the call against the tool's registry entry. The CLI already
// validated values; this catches wiring mistakes before anything is sent. A
// preview may lack the body, the upload or its content, because the policy
// can decide a dry run before --file is read.
func newPlan(call Call, preview bool) (*plan, error) {
	t := call.Tool
	p := &plan{tool: t, query: url.Values{}, beforeRequest: call.BeforeRequest}

	var pathErr error
	p.path = placeholder.ReplaceAllStringFunc(t.Path, func(m string) string {
		name := m[1 : len(m)-1]
		v := call.Path[name]
		if v == "" || strings.Trim(v, ".") == "" {
			pathErr = fmt.Errorf("h1api: %s: invalid or missing path value for {%s}", t.ID, name)
		}
		if name == "handle" {
			v = tools.NormalizeHandle(v)
		}
		return url.PathEscape(v)
	})
	if pathErr != nil {
		return nil, pathErr
	}

	for key, values := range call.Query {
		if !declaresQuery(t, key) {
			return nil, fmt.Errorf("h1api: %s: undeclared query parameter %q", t.ID, key)
		}
		p.query[key] = append([]string(nil), values...)
	}

	switch {
	case t.Body == nil && len(call.Body) > 0:
		return nil, fmt.Errorf("h1api: %s does not take a request body", t.ID)
	case t.Body != nil && (len(call.Body) > 0 || !preview) && !json.Valid(call.Body):
		return nil, fmt.Errorf("h1api: %s needs a JSON request body", t.ID)
	}
	p.body = call.Body

	for _, param := range t.Params {
		if param.In == tools.InAttachment {
			p.fileField = param.API
		}
	}
	if p.fileField == "" && call.Upload != nil {
		return nil, fmt.Errorf("h1api: %s does not take a file upload", t.ID)
	}
	if p.fileField != "" {
		check := validUpload
		if preview {
			check = validUploadPreview
		}
		if err := check(call.Upload); err != nil {
			return nil, fmt.Errorf("h1api: %s: %w", t.ID, err)
		}
		p.upload = call.Upload
	}
	return p, nil
}

func declaresQuery(t tools.Tool, key string) bool {
	for _, param := range t.Params {
		if param.In == tools.InQuery && param.API == key {
			return true
		}
	}
	return false
}

// validUpload checks an upload Execute can send.
func validUpload(u *Upload) error {
	if u == nil || u.Content == nil {
		return errors.New("missing file to upload")
	}
	return validUploadPreview(u)
}

// validUploadPreview checks what a preview shows of an upload: its name,
// size and declared type. Content is not needed, and a nil upload has
// nothing to check.
func validUploadPreview(u *Upload) error {
	if u == nil {
		return nil
	}
	switch {
	case u.Size < 0:
		return errors.New("negative upload size")
	case u.FileName == "" || u.FileName == "." || u.FileName == ".." || len(u.FileName) > 255:
		return fmt.Errorf("invalid upload file name %q", u.FileName)
	case !utf8.ValidString(u.FileName) || strings.ContainsAny(u.FileName, `/\`) ||
		strings.ContainsFunc(u.FileName, unicode.IsControl):
		return fmt.Errorf("upload file name %q must be a plain base name", u.FileName)
	}
	if u.ContentType != "" {
		if strings.ContainsFunc(u.ContentType, unicode.IsControl) {
			return fmt.Errorf("invalid upload content type %q", u.ContentType)
		}
		if _, _, err := mime.ParseMediaType(u.ContentType); err != nil {
			return fmt.Errorf("invalid upload content type %q", u.ContentType)
		}
	}
	return nil
}

// pageQuery returns the query for one request. idAfter, when non-empty, is
// the structured scopes filter[id__gt] cursor (omitting page[number] per
// HackerOne's keyset pagination contract).
func (p *plan) pageQuery(number, size int, idAfter string) url.Values {
	if !p.tool.Paginated {
		return p.query
	}
	q := make(url.Values, len(p.query)+3)
	for k, v := range p.query {
		q[k] = append([]string(nil), v...)
	}
	q.Set("page[size]", strconv.Itoa(size))
	if idAfter != "" {
		q.Set("filter[id__gt]", idAfter)
	} else {
		q.Set("page[number]", strconv.Itoa(number))
	}
	return q
}

func requestURL(base, path string, query url.Values) string {
	if len(query) == 0 {
		return base + path
	}
	return base + path + "?" + query.Encode()
}

// PreviewCall describes the first request Execute would send, without
// credentials, for --dry-run. It never reads upload content, and leaves out
// a body or upload the call does not carry.
func PreviewCall(call Call) (Preview, error) {
	p, err := newPlan(call, true)
	if err != nil {
		return Preview{}, err
	}
	query := p.query
	if p.tool.Paginated {
		pg, err := normalizePaging(p.tool, call.Page)
		if err != nil {
			return Preview{}, err
		}
		query = p.pageQuery(pg.Number, pg.Size, "")
	}
	pv := Preview{Method: p.tool.Method, URL: requestURL(BaseURL, p.path, query)}
	switch {
	case p.upload != nil:
		part := map[string]any{"field": p.fileField, "file_name": p.upload.FileName, "size": p.upload.Size}
		if ctype := declaredContentType(p.upload); ctype != "" {
			part["content_type"] = ctype
		}
		pv.Body = map[string]any{"multipart": part}
	case len(p.body) > 0:
		dec := json.NewDecoder(bytes.NewReader(p.body))
		dec.UseNumber()
		if err := dec.Decode(&pv.Body); err != nil {
			return Preview{}, fmt.Errorf("h1api: decode request body: %w", err)
		}
	}
	return pv, nil
}

// declaredContentType is the caller's type (canonicalized), else the one the
// extension implies, else "".
func declaredContentType(u *Upload) string {
	if u.ContentType != "" {
		if mt, params, err := mime.ParseMediaType(u.ContentType); err == nil {
			if formatted := mime.FormatMediaType(mt, params); formatted != "" {
				return formatted
			}
		}
		return u.ContentType
	}
	return mime.TypeByExtension(filepath.Ext(u.FileName))
}

// uploadContentType is the declared type, else the type sniffed from the
// first 512 bytes (rewinding afterwards).
func uploadContentType(u *Upload) (string, error) {
	if t := declaredContentType(u); t != "" {
		return t, nil
	}
	if _, err := u.Content.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("h1api: rewind upload: %w", err)
	}
	head := make([]byte, 512)
	n, err := io.ReadFull(u.Content, head)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return "", fmt.Errorf("h1api: read upload: %w", err)
	}
	if _, err := u.Content.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("h1api: rewind upload: %w", err)
	}
	return http.DetectContentType(head[:n]), nil
}

var quoteEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

// multipartBody streams the upload as a single-part form. Its length is
// known up front so the request is sent with Content-Length rather than
// chunked, and the file is never buffered in memory.
func multipartBody(field string, u *Upload) (body io.Reader, length int64, contentType string, err error) {
	ctype, err := uploadContentType(u)
	if err != nil {
		return nil, 0, "", err
	}
	if _, err := u.Content.Seek(0, io.SeekStart); err != nil {
		return nil, 0, "", fmt.Errorf("h1api: rewind upload: %w", err)
	}
	var head bytes.Buffer
	mw := multipart.NewWriter(&head)
	h := textproto.MIMEHeader{}
	h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="%s"; filename="%s"`,
		quoteEscaper.Replace(field), quoteEscaper.Replace(u.FileName)))
	h.Set("Content-Type", ctype)
	if _, err := mw.CreatePart(h); err != nil {
		return nil, 0, "", err
	}
	// Exactly what multipart.Writer.Close would write after the part.
	tail := "\r\n--" + mw.Boundary() + "--\r\n"
	length = int64(head.Len()) + u.Size + int64(len(tail))
	body = io.MultiReader(&head, io.LimitReader(u.Content, u.Size), strings.NewReader(tail))
	return body, length, mw.FormDataContentType(), nil
}
