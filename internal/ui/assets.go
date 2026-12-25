/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package ui

import (
	"bytes"
	_ "embed"
	"io"
)

//go:embed assets/styles.css
var stylesCSS []byte

//go:embed assets/app.js
var appJS []byte

func (s *Server) serveStatic(w io.Writer, req *liteReq) bool {
	var (
		contentType string
		body        []byte
	)
	switch req.path {
	case "/":
		contentType = "text/html; charset=utf-8"
		body = bytes.ReplaceAll(indexHTML, []byte("__SPORE_TOKEN__"), []byte(s.token))
	case "/assets/styles.css":
		contentType = "text/css; charset=utf-8"
		body = stylesCSS
	case "/assets/app.js":
		contentType = "application/javascript; charset=utf-8"
		body = appJS
	default:
		return false
	}
	if !s.validToken(req.queryParam("token")) {
		writeLiteError(w, statusForbidden, "invalid or missing session token")

		return true
	}
	writeLiteResponse(w, statusOK, contentType, body)

	return true
}
