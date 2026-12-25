package ingestion

import (
	"context"
	"hash/fnv"
	"net"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

type sessionCredentials struct {
	credentials.TransportCredentials
	handler *GRPCHandler
}

func (c sessionCredentials) Clone() credentials.TransportCredentials {
	return sessionCredentials{c.TransportCredentials.Clone(), c.handler}
}

func (c sessionCredentials) ServerHandshake(conn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	// A failed transport setup may close only the raw connection. Register
	// the session later, when the application handshake succeeds.
	s := &nodeSession{
		Conn:           conn,
		CommonAuthInfo: credentials.CommonAuthInfo{SecurityLevel: credentials.NoSecurity},
		handler:        c.handler,
	}
	return s, s, nil
}

type nodeSession struct {
	net.Conn
	credentials.CommonAuthInfo
	handler *GRPCHandler

	// Protected by handler.sessionsMu.
	nodeID  string
	binding bool
	revoked bool
	closed  bool
}

func (*nodeSession) AuthType() string { return "insecure" }

func (h *GRPCHandler) session(ctx context.Context) *nodeSession {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return nil
	}
	s, _ := p.AuthInfo.(*nodeSession)
	if s == nil || s.handler != h {
		return nil
	}
	return s
}

// Caller holds sessionsMu.
func (s *nodeSession) activeID() string {
	if s == nil || s.closed || s.revoked {
		return ""
	}
	return s.nodeID
}

func (s *nodeSession) Close() error {
	h := s.handler
	h.sessionsMu.Lock()
	if s.closed {
		h.sessionsMu.Unlock()
		return nil
	}
	s.closed = true
	group := h.sessions[s.nodeID]
	delete(group, s)
	if len(group) == 0 {
		delete(h.sessions, s.nodeID)
	}
	h.sessionsMu.Unlock()
	return s.Conn.Close()
}

// Concurrent first handshakes for different IDs can hold different node locks.
func (s *nodeSession) beginHandshake(id string) bool {
	h := s.handler
	h.sessionsMu.Lock()
	defer h.sessionsMu.Unlock()
	if s.closed || s.revoked || s.binding || (s.nodeID != "" && s.nodeID != id) {
		return false
	}
	s.binding = true
	return true
}

func (s *nodeSession) endHandshake() {
	s.handler.sessionsMu.Lock()
	s.binding = false
	s.handler.sessionsMu.Unlock()
}

func (s *nodeSession) bind(id string) bool {
	h := s.handler
	h.sessionsMu.Lock()
	defer h.sessionsMu.Unlock()
	if s.closed || s.revoked {
		return false
	}
	s.nodeID = id
	if h.sessions[id] == nil {
		h.sessions[id] = make(map[*nodeSession]struct{})
	}
	h.sessions[id][s] = struct{}{}
	return true
}

// RevokeNode runs under the node lock. Close re-enters sessionsMu.
func (h *GRPCHandler) RevokeNode(id string) {
	h.sessionsMu.Lock()
	conns := make([]*nodeSession, 0, len(h.sessions[id]))
	for s := range h.sessions[id] {
		s.revoked = true
		conns = append(conns, s)
	}
	h.sessionsMu.Unlock()
	for _, s := range conns {
		_ = s.Close()
	}
}

// LockNode serializes registration changes, handshakes and ACK writes.
// Unregistered IDs must not grow the lock table.
func (h *GRPCHandler) LockNode(ctx context.Context, id string) (func(), error) {
	hash := fnv.New32a()
	_, _ = hash.Write([]byte(id))
	lock := h.nodeLocks[hash.Sum32()%uint32(len(h.nodeLocks))]
	select {
	case lock <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-lock
			return nil, err
		}
		return func() { <-lock }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
