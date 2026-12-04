package h1api

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

type receivedUpload struct {
	contentLength    int64
	transferEncoding []string
	bodyLen          int
	field, fileName  string
	contentType      string
	data             []byte
	parts            int
}

func uploadServer(t *testing.T, got *[]receivedUpload, first func(http.ResponseWriter) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		rec := receivedUpload{contentLength: r.ContentLength, transferEncoding: r.TransferEncoding, bodyLen: len(raw)}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		mr, err := r.MultipartReader()
		if err != nil {
			t.Errorf("not multipart: %v", err)
			return
		}
		for {
			part, err := mr.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Errorf("multipart: %v", err)
				return
			}
			rec.parts++
			rec.field, rec.fileName = part.FormName(), part.FileName()
			rec.contentType = part.Header.Get("Content-Type")
			rec.data, _ = io.ReadAll(part)
		}
		*got = append(*got, rec)
		if first != nil && len(*got) == 1 && first(w) {
			return
		}
		writeJSON(w, 200, `{"data":{"id":"77","type":"attachment","attributes":{"file_name":"x"}}}`)
	})
}

func TestUploadIsStreamedMultipart(t *testing.T) {
	data := append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{0, 1, 2, 3}, 4096)...)
	var got []receivedUpload
	c, _ := newTestClient(t, uploadServer(t, &got, nil), Options{})
	res, err := c.Execute(context.Background(), Call{
		Tool: lookup(t, "intents.attach"), Path: map[string]string{"id": "5"},
		Upload: &Upload{FileName: `poc "final".png`, Content: bytes.NewReader(data), Size: int64(len(data))},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("server saw %d uploads, want 1", len(got))
	}
	u := got[0]
	if u.field != "files[]" || u.fileName != `poc "final".png` || u.contentType != "image/png" || u.parts != 1 {
		t.Errorf("part = field %q file %q type %q (%d parts), want files[] %q image/png (1 part)",
			u.field, u.fileName, u.contentType, u.parts, `poc "final".png`)
	}
	if !bytes.Equal(u.data, data) {
		t.Errorf("uploaded %d bytes, want the %d file bytes", len(u.data), len(data))
	}
	if u.contentLength != int64(u.bodyLen) || u.contentLength <= int64(len(data)) || len(u.transferEncoding) != 0 {
		t.Errorf("Content-Length %d, body %d bytes, Transfer-Encoding %v; want an exact length and no chunking",
			u.contentLength, u.bodyLen, u.transferEncoding)
	}
	if m, _ := res.Data.(map[string]any); m["id"] != "77" {
		t.Errorf("data = %v, want the attachment resource", res.Data)
	}
}

func TestUploadIsRewoundForRetry(t *testing.T) {
	data := []byte("%PDF-1.4 evidence")
	var got []receivedUpload
	rateLimitFirst := func(w http.ResponseWriter) bool {
		w.Header().Set("Retry-After", "1")
		writeJSON(w, 429, `{}`)
		return true
	}
	c, _ := newTestClient(t, uploadServer(t, &got, rateLimitFirst), Options{})
	_, err := c.Execute(context.Background(), Call{
		Tool: lookup(t, "intents.attach"), Path: map[string]string{"id": "5"},
		Upload: &Upload{FileName: "evidence", Content: bytes.NewReader(data), Size: int64(len(data))},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("server saw %d uploads, want 2", len(got))
	}
	for i, u := range got {
		if !bytes.Equal(u.data, data) || u.contentType != "application/pdf" {
			t.Errorf("attempt %d: %q as %q, want the full file as sniffed application/pdf", i+1, u.data, u.contentType)
		}
	}
}

type unseekable struct{ io.Reader }

func (unseekable) Seek(int64, int) (int64, error) { return 0, errors.New("seek failed") }

func TestUploadPreparationFailureIsNotANetworkError(t *testing.T) {
	var hits atomic.Int32
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }), Options{})
	_, err := c.Execute(context.Background(), Call{
		Tool: lookup(t, "intents.attach"), Path: map[string]string{"id": "5"},
		Upload: &Upload{FileName: "a.txt", Content: unseekable{strings.NewReader("x")}, Size: 1},
	})
	var apiErr *APIError
	if err == nil || errors.As(err, &apiErr) || hits.Load() != 0 {
		t.Errorf("err = %v (%T) after %d requests, want a plain error before sending", err, err, hits.Load())
	}
}

func TestUploadRejectsUnsafeFileNames(t *testing.T) {
	var hits atomic.Int32
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }), Options{})
	for _, name := range []string{"", "..", "../etc/passwd", `a\b.txt`, "a\r\nX-Evil: 1", "bad\x00.txt"} {
		_, err := c.Execute(context.Background(), Call{
			Tool: lookup(t, "intents.attach"), Path: map[string]string{"id": "5"},
			Upload: &Upload{FileName: name, Content: strings.NewReader("x"), Size: 1},
		})
		if err == nil {
			t.Errorf("file name %q accepted", name)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("server saw %d requests, want 0", hits.Load())
	}
}
