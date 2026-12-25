/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

// Package ui serves a loopback-only, token-authenticated local web GUI for
// packing, inspecting, diffing, unpacking, and generating spore keypairs.
package ui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
)

//go:embed index.html
var indexHTML []byte

// Server runs the local spore web UI on a loopback listener.
type Server struct {
	addr     string
	token    string
	listener net.Listener
	cancel   context.CancelFunc
	closeOne sync.Once
}

// Start binds a loopback-only HTTP/1.1 server on addr (default "127.0.0.1:0").
func Start(ctx context.Context, addr string) (*Server, error) {
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	if !isLoopbackAddr(addr) {
		return nil, errors.New("ui server must bind to a loopback address (127.0.0.1 or localhost)")
	}
	token, err := generateToken()
	if err != nil {
		return nil, err
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", addr, err)
	}
	tuneRuntimeForUI()

	srvCtx, cancel := context.WithCancel(ctx)
	s := &Server{
		addr:     ln.Addr().String(),
		token:    token,
		listener: ln,
		cancel:   cancel,
	}
	go s.watchShutdown(srvCtx)

	return s, nil
}

func tuneRuntimeForUI() {
	if runtime.GOMAXPROCS(0) > 4 {
		runtime.GOMAXPROCS(4)
	}
	debug.SetGCPercent(20)
}

// URL returns the authenticated local URL for opening in a browser.
func (s *Server) URL() string {
	return fmt.Sprintf("http://%s/?token=%s", s.addr, s.token)
}

// Token returns the per-session authentication token.
func (s *Server) Token() string {
	return s.token
}

// Addr returns the bound host:port string.
func (s *Server) Addr() string {
	return s.addr
}

// Serve blocks until the server stops.
func (s *Server) Serve() error {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}

			return fmt.Errorf("accept ui connection: %w", err)
		}
		go s.serveConn(conn)
	}
}

// Shutdown gracefully stops the HTTP listener.
func (s *Server) Shutdown(_ context.Context) error {
	s.cancel()
	s.closeListener()

	return nil
}

func (s *Server) closeListener() {
	s.closeOne.Do(func() { _ = s.listener.Close() })
}

func (s *Server) watchShutdown(ctx context.Context) {
	<-ctx.Done()
	s.closeListener()
}

func (s *Server) dispatch(w io.Writer, req *liteReq) {
	if req.method == "GET" && req.path == "/" {
		s.handleIndex(w, req)

		return
	}
	if req.method != "POST" || !strings.HasPrefix(req.path, "/api/") {
		writeLiteError(w, statusNotFound, "not found")

		return
	}
	if !s.validToken(req.header("X-Spore-Token")) {
		writeJSONError(w, statusForbidden, "invalid session token")

		return
	}
	defer reclaimMemory()

	s.dispatchAPI(w, req)
}

func (s *Server) dispatchAPI(w io.Writer, req *liteReq) {
	switch req.path {
	case "/api/pack":
		s.handlePack(w, req)
	case "/api/inspect":
		s.handleInspect(w, req)
	case "/api/diff":
		s.handleDiff(w, req)
	case "/api/unpack":
		s.handleUnpack(w, req)
	case "/api/keygen":
		s.handleKeygen(w, req)
	case "/api/browse":
		s.handleBrowse(w, req)
	case "/api/shutdown":
		s.handleShutdown(w)
	default:
		writeJSONError(w, statusNotFound, "unknown endpoint")
	}
}

func (s *Server) handleIndex(w io.Writer, req *liteReq) {
	if !s.validToken(req.queryParam("token")) {
		writeLiteError(w, statusForbidden, "invalid or missing session token")

		return
	}
	writeLiteResponse(w, statusOK, "text/html; charset=utf-8", indexHTML)
}

func (s *Server) validToken(got string) bool {
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) == 1
}

func (s *Server) handleShutdown(w io.Writer) {
	writeJSON(w, statusOK, map[string]any{"ok": true})
	go s.cancel()
}

func reclaimMemory() {
	runtime.GC()
	debug.FreeOSMemory()
}

func generateToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate session token: %w", err)
	}

	return hex.EncodeToString(buf), nil
}

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)

	return ip != nil && ip.IsLoopback()
}
