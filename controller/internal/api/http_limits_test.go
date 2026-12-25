package api

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/littlewolf9527/xsight/controller/internal/store"
	"golang.org/x/crypto/bcrypt"
)

func bodyServer(t *testing.T, h http.Handler, read, idle time.Duration) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(h)
	s.Config.ReadHeaderTimeout = read / 3
	s.Config.ReadTimeout = read
	s.Config.IdleTimeout = idle
	s.Start()
	t.Cleanup(s.Close)
	s.Client().Timeout = 10 * time.Second
	s.Client().Transport.(*http.Transport).ExpectContinueTimeout = time.Second
	return s
}

func bodyRequest(t *testing.T, s *httptest.Server, method, path, token, body string, chunked bool, want int) {
	t.Helper()
	req, err := http.NewRequest(method, s.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatalf("create request: %T", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if chunked {
		req.ContentLength = -1
		req.TransferEncoding = []string{"chunked"}
	} else if req.ContentLength > 4<<20 {
		// Let the server reject the headers before a large upload races the connection close.
		req.Header.Set("Expect", "100-continue")
	}
	resp, err := s.Client().Do(req)
	if err != nil {
		t.Fatalf("%s %s failed: %T", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %T", err)
	}
	if resp.StatusCode != want {
		t.Errorf("%s %s status=%d want=%d", method, path, resp.StatusCode, want)
	}
	if want == 413 && (string(data) != `{"error":"request body too large"}` || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json")) {
		t.Error("expected a single JSON body size error")
	}
}

func sizedJSON(object string, size int) string {
	// The decoder may stop at the closing brace without reading trailing whitespace.
	return object[:len(object)-1] + strings.Repeat(" ", size-len(object)) + "}"
}

func TestHTTP_G1_LoginBody(t *testing.T) {
	const limit = 64 << 10
	hash, err := bcrypt.GenerateFromPassword([]byte(dao13bPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		size    int
		chunked bool
		want    int
	}{
		{"length_exact", limit, false, 200},
		{"chunked_exact", limit, true, 200},
		{"length_over", limit + 1, false, 413},
		{"chunked_over", limit + 1, true, 413},
	} {
		t.Run(tc.name, func(t *testing.T) {
			users := dao13bUserFixture(t)
			for id, user := range users.rows {
				user.Password = string(hash)
				users.rows[id] = user
			}
			s := bodyServer(t, dao13bRouter(&dao13bAuthStore{users: users}), 30*time.Second, 120*time.Second)
			login := func(name, password string) string {
				return fmt.Sprintf(`{"username":%q,"password":%q}`, name, password)
			}
			body := sizedJSON(login("admin", dao13bPassword), tc.size)
			bodyRequest(t, s, "POST", "/api/login", "", body, tc.chunked, tc.want)
			users.mu.Lock()
			calls := users.loginCalls
			users.mu.Unlock()
			if tc.size == limit {
				if calls != 1 {
					t.Errorf("login lookups=%d want=1", calls)
				}
				return
			}
			if calls != 0 {
				t.Errorf("oversized login lookups=%d want=0", calls)
			}

			// Probe both quotas through the same router and source address.
			for _, name := range []string{"admin", "viewer", "operator", "superuser"} {
				for range loginMaxPerUserAddr {
					bodyRequest(t, s, "POST", "/api/login", "", login(name, "wrong"), false, 401)
				}
				if name == "admin" {
					bodyRequest(t, s, "POST", "/api/login", "", login(name, "wrong"), false, 429)
				}
			}
			bodyRequest(t, s, "POST", "/api/login", "", login("another", "wrong"), false, 429)
			s.Close()
			if users.loginCalls != loginMaxPerAddr {
				t.Errorf("quota probe lookups=%d want=%d", users.loginCalls, loginMaxPerAddr)
			}
		})
	}
}

type bodyReadProbe struct {
	io.ReadCloser
	called bool
}

func (b *bodyReadProbe) Read(p []byte) (int, error) {
	b.called = true
	return b.ReadCloser.Read(p)
}

func TestHTTP_G2_WriteBody(t *testing.T) {
	const limit = 4 << 20
	for _, tc := range []struct {
		name    string
		size    int
		chunked bool
		want    int
		writes  int
	}{
		{"length_exact", limit, false, 200, 1},
		{"chunked_exact", limit, true, 200, 1},
		{"length_over", limit + 1, false, 413, 0},
		{"chunked_over", limit + 1, true, 413, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := dao13bAuditFixture(t)
			admin := dao13bToken(t, st.users.rows[1])
			router := dao13bRouter(st)
			var probe bodyReadProbe
			s := bodyServer(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				// Observe only Gin reads, leaving net/http's own body drain untouched.
				r := req.WithContext(req.Context())
				probe.ReadCloser = req.Body
				r.Body = &probe
				router.ServeHTTP(w, r)
			}), 30*time.Second, 120*time.Second)
			body := sizedJSON(`{"username":"renamed"}`, tc.size)
			bodyRequest(t, s, "PUT", "/api/users/2", admin, body, tc.chunked, tc.want)
			s.Close()
			if wantRead := tc.chunked || tc.want != 413; probe.called != wantRead {
				t.Errorf("handler read body=%t want=%t", probe.called, wantRead)
			}
			// JWT validation reads the admin once. Only a bound update can read its target.
			if st.users.getCalls != 1+tc.writes || st.users.updateCalls != tc.writes || len(st.audit.rows) != tc.writes {
				t.Errorf("gets/updates/audits=%d/%d/%d want=%d/%d/%d",
					st.users.getCalls, st.users.updateCalls, len(st.audit.rows), 1+tc.writes, tc.writes, tc.writes)
			}
			wantName := "viewer"
			if tc.writes == 1 {
				wantName = "renamed"
			}
			if st.users.rows[2].Username != wantName {
				t.Errorf("stored username should be %q", wantName)
			}
		})
	}
}

func TestHTTP_G3_Authorization(t *testing.T) {
	st := dao13bAuditFixture(t)
	viewer := dao13bToken(t, st.users.rows[2])
	s := bodyServer(t, dao13bRouter(st), 30*time.Second, 120*time.Second)
	body := sizedJSON(`{"username":"renamed"}`, (4<<20)+1)
	t.Run("anonymous", func(t *testing.T) {
		bodyRequest(t, s, "PUT", "/api/users/2", "", body, false, 401)
	})
	t.Run("viewer", func(t *testing.T) {
		bodyRequest(t, s, "PUT", "/api/users/2", viewer, body, false, 403)
	})
}

func bodyConn(t *testing.T, s *httptest.Server) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", s.Listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial: %T", err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set deadline: %T", err)
	}
	return conn, bufio.NewReader(conn)
}

func readBodyResponse(t *testing.T, reader *bufio.Reader, want int) {
	t.Helper()
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatalf("read response headers: %T", err)
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatalf("read response body: %T", err)
	}
	if resp.StatusCode != want {
		t.Errorf("status=%d want=%d", resp.StatusCode, want)
	}
}

func requireServerEOF(t *testing.T, reader *bufio.Reader, start time.Time, timeout time.Duration) {
	t.Helper()
	if _, err := reader.ReadByte(); err != io.EOF {
		t.Fatalf("expected server EOF, got %T after %v", err, time.Since(start))
	}
	elapsed := time.Since(start)
	t.Logf("server EOF after %v (timeout %v)", elapsed, timeout)
	if elapsed < timeout {
		t.Errorf("premature close after %v", elapsed)
	}
}

func TestHTTP_G4_StalledBody(t *testing.T) {
	const read = 300 * time.Millisecond
	st := dao13bAuditFixture(t)
	admin := dao13bToken(t, st.users.rows[1])
	s := bodyServer(t, dao13bRouter(st), read, 3*time.Second)
	for _, tc := range []struct {
		name, request, auth string
		want                int
	}{
		{"login", "POST /api/login", "", 400},
		{"write", "PUT /api/users/2", "Authorization: Bearer " + admin + "\r\n", 400},
		{"anonymous", "PUT /api/users/2", "", 401},
		{"options", "OPTIONS *", "", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			conn, reader := bodyConn(t, s)
			if _, err := fmt.Fprintf(conn, "%s HTTP/1.1\r\nHost: 192.0.2.1\r\n%sContent-Type: application/json\r\nContent-Length: 32\r\n\r\n{", tc.request, tc.auth); err != nil {
				t.Fatalf("write partial request: %T", err)
			}
			readBodyResponse(t, reader, tc.want)
			requireServerEOF(t, reader, start, read)
		})
	}
}

func TestHTTP_G5_SlowHandler(t *testing.T) {
	const read = 300 * time.Millisecond
	for _, name := range []string{"length", "chunked"} {
		t.Run(name, func(t *testing.T) {
			r := dao13bRouter(nil)
			r.POST("/slow", limitBody(64<<10), func(c *gin.Context) {
				data, err := io.ReadAll(c.Request.Body)
				if err != nil || string(data) != "{}" || (c.Request.ContentLength == -1) != (name == "chunked") {
					c.Status(http.StatusBadRequest)
					return
				}
				ctx := c.Request.Context()
				select {
				case <-ctx.Done():
					c.Status(http.StatusRequestTimeout)
					return
				case <-time.After(2 * read):
				}
				if err := ctx.Err(); err != nil {
					t.Errorf("request context canceled after EOF: %v", err)
				}
				c.Status(http.StatusOK)
			})
			s := bodyServer(t, r, read, 3*time.Second)
			bodyRequest(t, s, "POST", "/slow", "", "{}", name == "chunked", 200)
		})
	}
}

func TestHTTP_G6_KeepAlive(t *testing.T) {
	const read, idle = 150 * time.Millisecond, time.Second
	st := dao13bAuditFixture(t)
	admin := dao13bToken(t, st.users.rows[1])
	s := bodyServer(t, dao13bRouter(st), read, idle)
	conn, reader := bodyConn(t, s)
	get := func() {
		t.Helper()
		if _, err := fmt.Fprintf(conn, "GET /api/users HTTP/1.1\r\nHost: 192.0.2.1\r\nAuthorization: Bearer %s\r\n\r\n", admin); err != nil {
			t.Fatalf("write request: %T", err)
		}
		readBodyResponse(t, reader, 200)
	}
	get()
	first := time.Now()
	if err := conn.SetReadDeadline(first.Add(2 * read)); err != nil {
		t.Fatalf("set reuse deadline: %T", err)
	}
	if _, err := reader.ReadByte(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("connection did not stay idle: %T", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(2 * idle)); err != nil {
		t.Fatalf("set close deadline: %T", err)
	}
	second := time.Now()
	if gap := second.Sub(first); gap <= read || gap >= idle {
		t.Fatalf("request gap=%v outside (%v, %v)", gap, read, idle)
	}
	get()
	requireServerEOF(t, reader, second, idle)
}

type bodyListeners struct {
	store.FlowListenerRepo
	updates int
}

func (r *bodyListeners) Get(_ context.Context, id int) (*store.FlowListener, error) {
	return &store.FlowListener{ID: id, NodeID: "flow"}, nil
}

func (r *bodyListeners) Update(context.Context, *store.FlowListener) error {
	r.updates++
	return nil
}

type bodySources struct {
	store.FlowSourceRepo
	updates int
}

func (r *bodySources) Get(_ context.Context, id int) (*store.FlowSource, error) {
	return &store.FlowSource{ID: id, ListenerID: 1, DeviceIP: "192.0.2.1"}, nil
}

func (r *bodySources) Update(context.Context, *store.FlowSource) error {
	r.updates++
	return nil
}

type bodyStore struct {
	*dao13bAuditStore
	listeners bodyListeners
	sources   bodySources
}

func (s *bodyStore) FlowListeners() store.FlowListenerRepo { return &s.listeners }
func (s *bodyStore) FlowSources() store.FlowSourceRepo     { return &s.sources }

func sendTruncatedChunk(t *testing.T, s *httptest.Server, method, path, token, object string) {
	t.Helper()
	conn, reader := bodyConn(t, s)
	auth := ""
	if token != "" {
		auth = "Authorization: Bearer " + token + "\r\n"
	}
	// The first chunk is valid JSON. Half-close inside the next chunk to keep the response readable.
	if _, err := fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: 192.0.2.1\r\n%sContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n%x\r\n%s\r\n8\r\n  ", method, path, auth, len(object), object); err != nil {
		t.Fatalf("write request: %T", err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("half-close request: %T", err)
	}
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatalf("read response: %T", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 400 || string(data) != `{"error":"unexpected EOF"}` {
		t.Errorf("expected a single unexpected EOF error, status=%d read error=%T", resp.StatusCode, err)
	}
}

func TestHTTPChunkedBody(t *testing.T) {
	type calls struct{ logins, users, listeners, sources, audits int }
	for _, route := range []struct {
		name, method, path, object string
		limit                      int
		success                    calls
	}{
		{"login", "POST", "/api/login", fmt.Sprintf(`{"username":"admin","password":%q}`, dao13bPassword), 64 << 10, calls{logins: 1}},
		{"user", "PUT", "/api/users/2", `{"username":"renamed"}`, 4 << 20, calls{users: 1, audits: 1}},
		{"listener", "PUT", "/api/flow-listeners/1", `{"listen_address":":6343","protocol_mode":"sflow"}`, 4 << 20, calls{listeners: 1}},
		{"source", "PUT", "/api/flow-sources/2", `{"name":"edge","device_ip":"192.0.2.1","sample_mode":"auto"}`, 4 << 20, calls{sources: 1}},
	} {
		for _, tc := range []struct {
			name         string
			size, status int
			want         calls
		}{
			{"exact", route.limit, 200, route.success},
			{"over", route.limit + 1, 413, calls{}},
			{"disconnect", 0, 400, calls{}},
		} {
			t.Run(route.name+"_"+tc.name, func(t *testing.T) {
				st := &bodyStore{dao13bAuditStore: dao13bAuditFixture(t)}
				token := ""
				if route.method == "PUT" {
					token = dao13bToken(t, st.users.rows[1])
				}
				s := bodyServer(t, dao13bRouter(st), 30*time.Second, 120*time.Second)
				if tc.name == "disconnect" {
					sendTruncatedChunk(t, s, route.method, route.path, token, route.object)
				} else {
					body := route.object + strings.Repeat(" ", tc.size-len(route.object))
					bodyRequest(t, s, route.method, route.path, token, body, true, tc.status)
				}
				s.Close()
				got := calls{st.users.loginCalls, st.users.updateCalls, st.listeners.updates, st.sources.updates, len(st.audit.rows)}
				if got != tc.want {
					t.Errorf("store calls=%+v want=%+v", got, tc.want)
				}
				t.Logf("store calls=%+v", got)
			})
		}
	}
}

func TestHTTPChunkedAuthorization(t *testing.T) {
	st := dao13bAuditFixture(t)
	router := dao13bRouter(st)
	body := sizedJSON(`{"username":"renamed"}`, (4<<20)+1)
	for _, tc := range []struct {
		name, token string
		want        int
	}{
		{"anonymous", "", 401},
		{"viewer", dao13bToken(t, st.users.rows[2]), 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probe := &bodyReadProbe{ReadCloser: io.NopCloser(strings.NewReader(body))}
			req := httptest.NewRequest("PUT", "/api/users/2", probe)
			req.ContentLength = -1
			req.TransferEncoding = []string{"chunked"}
			req.Header.Set("Content-Type", "application/json")
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)
			if w.Code != tc.want || probe.called || st.users.updateCalls != 0 || len(st.audit.rows) != 0 {
				t.Fatalf("status=%d read=%t updates=%d audits=%d want %d/false/0/0",
					w.Code, probe.called, st.users.updateCalls, len(st.audit.rows), tc.want)
			}
		})
	}
}
