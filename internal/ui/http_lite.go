/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package ui

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	maxHeaderBytes = 16 << 10
	maxBodyBytes   = 1 << 20
	connReadLimit  = 10 * time.Second
	connWriteLimit = 60 * time.Second

	statusOK            = 200
	statusBadRequest    = 400
	statusForbidden     = 403
	statusNotFound      = 404
	statusMethodAllowed = 405
	statusTooLarge      = 413
	statusConflict      = 409
	statusInternalErr   = 500
)

type liteReq struct {
	method  string
	path    string
	query   string
	headers map[string]string
	body    []byte
}

func (r *liteReq) header(name string) string {
	return r.headers[strings.ToLower(name)]
}

func (r *liteReq) queryParam(key string) string {
	for pair := range strings.SplitSeq(r.query, "&") {
		k, v, ok := strings.Cut(pair, "=")
		if ok && k == key {
			return v
		}
	}

	return ""
}

func (s *Server) serveConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()                     //nolint:gosec // best-effort conn close
	_ = conn.SetReadDeadline(time.Now().Add(connReadLimit)) //nolint:gosec // best-effort deadline

	req, errCode, errMsg := readLiteRequest(conn)
	if errCode != 0 {
		writeLiteError(conn, errCode, errMsg)

		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(connWriteLimit)) //nolint:gosec // best-effort deadline
	s.dispatch(conn, req)
}

func readLiteRequest(conn net.Conn) (*liteReq, int, string) {
	br := bufio.NewReaderSize(io.LimitReader(conn, maxHeaderBytes+maxBodyBytes), 4096)
	line, err := br.ReadString('\n')
	if err != nil {
		return nil, statusBadRequest, "malformed request line"
	}
	method, target, ok := parseRequestLine(strings.TrimRight(line, "\r\n"))
	if !ok {
		return nil, statusBadRequest, "invalid request line"
	}
	headers, err := readHeaders(br)
	if err != nil {
		return nil, statusBadRequest, "malformed headers"
	}
	body, code, msg := readBody(br, headers["content-length"])
	if code != 0 {
		return nil, code, msg
	}
	path, query, _ := strings.Cut(target, "?")

	return &liteReq{
		method:  method,
		path:    path,
		query:   query,
		headers: headers,
		body:    body,
	}, 0, ""
}

func parseRequestLine(line string) (method, target string, ok bool) {
	parts := strings.SplitN(line, " ", 3)
	if len(parts) != 3 || !strings.HasPrefix(parts[2], "HTTP/1.") {
		return "", "", false
	}

	return parts[0], parts[1], true
}

func readHeaders(br *bufio.Reader) (map[string]string, error) {
	hdrs := make(map[string]string, 8)
	for range 64 {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("read header: %w", err)
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			return hdrs, nil
		}
		k, v, ok := strings.Cut(trimmed, ":")
		if !ok {
			return nil, errors.New("invalid header")
		}
		hdrs[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}

	return nil, errors.New("too many headers")
}

func readBody(br *bufio.Reader, contentLen string) ([]byte, int, string) {
	if contentLen == "" {
		return nil, 0, ""
	}
	n, err := strconv.Atoi(contentLen)
	if err != nil || n < 0 {
		return nil, statusBadRequest, "invalid Content-Length"
	}
	if n > maxBodyBytes {
		return nil, statusTooLarge, "request body too large"
	}
	if n == 0 {
		return nil, 0, ""
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(br, buf); err != nil {
		return nil, statusBadRequest, "incomplete request body"
	}

	return buf, 0, ""
}

func decodeJSONBody(req *liteReq, dst any) error {
	if err := json.Unmarshal(req.body, dst); err != nil {
		return fmt.Errorf("invalid request JSON: %w", err)
	}

	return nil
}

func writeLiteResponse(w io.Writer, status int, contentType string, body []byte) {
	hdr := fmt.Sprintf(
		"HTTP/1.1 %d %s\r\n"+
			"Content-Type: %s\r\n"+
			"Cache-Control: no-store\r\n"+
			"Content-Length: %d\r\n"+
			"Connection: close\r\n\r\n",
		status, statusText(status), contentType, len(body),
	)
	_, _ = io.WriteString(w, hdr) //nolint:gosec // best-effort HTTP response write
	_, _ = w.Write(body)          //nolint:gosec // best-effort HTTP response write
}

func writeJSON(w io.Writer, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		writeLiteResponse(w, statusInternalErr, "application/json", []byte(`{"ok":false}`))

		return
	}
	writeLiteResponse(w, status, "application/json", b)
}

func writeJSONError(w io.Writer, status int, msg string) {
	writeJSON(w, status, map[string]any{"ok": false, "error": msg})
}

func writeLiteError(w io.Writer, status int, msg string) {
	writeLiteResponse(w, status, "text/plain; charset=utf-8", []byte(msg+"\n"))
}

func statusText(code int) string {
	switch code {
	case statusOK:
		return "OK"
	case statusBadRequest:
		return "Bad Request"
	case statusForbidden:
		return "Forbidden"
	case statusNotFound:
		return "Not Found"
	case statusMethodAllowed:
		return "Method Not Allowed"
	case statusConflict:
		return "Conflict"
	case statusTooLarge:
		return "Payload Too Large"
	default:
		return "Internal Server Error"
	}
}
