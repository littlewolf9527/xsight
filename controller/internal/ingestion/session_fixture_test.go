package ingestion_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/littlewolf9527/xsight/controller/internal/api"
	"github.com/littlewolf9527/xsight/controller/internal/ingestion"
	pb "github.com/littlewolf9527/xsight/controller/internal/pb"
	"github.com/littlewolf9527/xsight/controller/internal/store"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type sessionStore struct {
	store.Store
	nodes *sessionNodes
}

type emptyPrefixes struct{ store.PrefixRepo }
type emptyThresholds struct{ store.ThresholdRepo }
type sessionListeners struct {
	store.FlowListenerRepo
	err error
}
type sessionAudit struct{ store.AuditLogRepo }

func (s sessionStore) Nodes() store.NodeRepo         { return s.nodes }
func (sessionStore) Prefixes() store.PrefixRepo      { return emptyPrefixes{} }
func (sessionStore) Thresholds() store.ThresholdRepo { return emptyThresholds{} }
func (s sessionStore) FlowListeners() store.FlowListenerRepo {
	s.nodes.mu.Lock()
	defer s.nodes.mu.Unlock()
	return sessionListeners{err: s.nodes.listenerErr}
}
func (sessionStore) AuditLog() store.AuditLogRepo                       { return sessionAudit{} }
func (emptyPrefixes) List(context.Context) ([]store.WatchPrefix, error) { return nil, nil }
func (emptyThresholds) List(context.Context) ([]store.Threshold, error) { return nil, nil }
func (r sessionListeners) List(context.Context, string) ([]store.FlowListener, error) {
	if r.err != nil {
		return []store.FlowListener{{ID: 1, NodeID: "n1"}}, nil
	}
	return nil, nil
}
func (r sessionListeners) Delete(context.Context, int) error       { return r.err }
func (sessionAudit) Create(context.Context, *store.AuditLog) error { return nil }

type sessionNodes struct {
	store.NodeRepo
	mu                    sync.Mutex
	rows                  map[string]store.Node
	writes                map[string]int
	acks, failures        int
	writeErr, listenerErr error
	blockOp               string
	entered               chan context.Context
	release               chan struct{}
}

func (r *sessionNodes) block(t *testing.T, op string) (<-chan context.Context, func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ch := make(chan struct{})
	r.blockOp, r.entered, r.release = op, make(chan context.Context, 1), ch
	release := sync.OnceFunc(func() { close(ch) })
	t.Cleanup(release)
	return r.entered, release
}

// Pause exactly one call, without holding the simulated database lock.
func (r *sessionNodes) pause(ctx context.Context, id, op string) error {
	r.mu.Lock()
	if id != "n1" || op != r.blockOp {
		r.mu.Unlock()
		return nil
	}
	r.blockOp = ""
	entered, release := r.entered, r.release
	r.mu.Unlock()
	entered <- ctx
	select {
	case <-release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (r *sessionNodes) Get(ctx context.Context, id string) (*store.Node, error) {
	r.mu.Lock()
	row, ok := r.rows[id]
	r.mu.Unlock()
	if !ok {
		return nil, errors.New("missing node")
	}
	if err := r.pause(ctx, id, "get"); err != nil {
		return nil, err
	}
	return &row, nil
}

func (r *sessionNodes) List(context.Context) ([]store.Node, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var rows []store.Node
	for _, n := range r.rows {
		rows = append(rows, n)
	}
	return rows, nil
}

func (r *sessionNodes) Create(_ context.Context, n *store.Node) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.rows[n.ID]; ok {
		return errors.New("duplicate node")
	}
	r.rows[n.ID] = *n
	return nil
}

func (r *sessionNodes) Update(ctx context.Context, n *store.Node) error {
	if err := r.pause(ctx, n.ID, "update"); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	row := r.rows[n.ID]
	row.Enabled, row.Description, row.Mode = n.Enabled, n.Description, n.Mode
	r.rows[n.ID] = row
	return r.writeErr
}

func (r *sessionNodes) Delete(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.rows, id)
	return r.writeErr
}

func (r *sessionNodes) UpdateMode(_ context.Context, id, mode string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.writes[id]++
	row := r.rows[id]
	row.Mode = mode
	r.rows[id] = row
	return nil
}

func (r *sessionNodes) UpdateDeliveryVersionCurrent(_ context.Context, id string, v int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.writes[id]++
	row := r.rows[id]
	row.DeliveryVersionCurrent = v
	r.rows[id] = row
	return nil
}

func (r *sessionNodes) UpdateACK(ctx context.Context, id string, v int64) error {
	if err := r.pause(ctx, id, "ack"); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.acks++
	row := r.rows[id]
	row.DeliveryVersionApplied = v
	r.rows[id] = row
	return nil
}

func (r *sessionNodes) MarkConfigFailed(_ context.Context, id string, v int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failures++
	row := r.rows[id]
	row.ConfigStatus = "failed"
	r.rows[id] = row
	return nil
}

func (r *sessionNodes) snapshot(id string) (store.Node, int, int, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.rows[id], r.writes[id], r.acks, r.failures
}

type sessionRig struct {
	ctx    context.Context
	db     *sessionNodes
	ns     *ingestion.NodeState
	h      *ingestion.GRPCHandler
	pool   *ingestion.SampleWorkerPool
	router http.Handler
	addr   string
	calls  [3]atomic.Int64
}

func newRig(t *testing.T) *sessionRig {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	f := &sessionRig{ctx: ctx, ns: ingestion.NewNodeState(), db: &sessionNodes{
		rows: map[string]store.Node{
			"n1": {ID: "n1", APIKey: "fixture-1", Enabled: true, Mode: "xdp", DeliveryVersionCurrent: 7},
			"n2": {ID: "n2", APIKey: "fixture-2", Enabled: true, Mode: "xdp", DeliveryVersionCurrent: 7},
		}, writes: make(map[string]int),
	}}
	st := sessionStore{nodes: f.db}
	f.pool = ingestion.NewSampleWorkerPool(func(string, *pb.SampleBatch) { f.calls[1].Add(1) })
	t.Cleanup(f.pool.Close)
	f.h = ingestion.NewGRPCHandler(ingestion.GRPCHandlerConfig{
		Store: st, NodeState: f.ns, SamplePool: f.pool,
		OnStats:    func(string, *pb.StatsReport) { f.calls[0].Add(1) },
		OnCritical: func(string, *pb.CriticalEvent) { f.calls[2].Add(1) },
	})
	f.router = api.NewRouter(api.Dependencies{Store: st, NodeState: f.ns, NodeSessions: f.h, APIKey: "fixture-admin"})
	return f
}

func (f *sessionRig) serve(t *testing.T, opts ...grpc.ServerOption) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.addr = l.Addr().String()
	srv := ingestion.ServerForTest(f.h, opts...)
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(l) }()
	t.Cleanup(func() { srv.Stop(); <-done; srv.GracefulStop() })
}

func tcpRig(t *testing.T) *sessionRig {
	t.Helper()
	f := newRig(t)
	f.serve(t)
	return f
}

type nodeClient struct {
	pb.XSightServiceClient
	conn *grpc.ClientConn
	ctx  context.Context
}

func (f *sessionRig) dial(t *testing.T, opts ...grpc.DialOption) nodeClient {
	t.Helper()
	opts = append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithDisableRetry())
	conn, err := grpc.NewClient("passthrough:///"+f.addr, opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return nodeClient{pb.NewXSightServiceClient(conn), conn, f.ctx}
}

func (c nodeClient) handshake(t *testing.T, id, key, reason string) {
	t.Helper()
	r, err := c.Handshake(c.ctx, &pb.NodeHandshake{NodeId: id, ApiKey: key, Interfaces: []string{"eth0"}})
	if err != nil || r == nil || r.Accepted != (reason == "") || r.RejectReason != reason {
		t.Fatalf("handshake %s accepted=%v reason=%q err=%v, want reason=%q", id, r.GetAccepted(), r.GetRejectReason(), err, reason)
	}
}

func (f *sessionRig) connected(t *testing.T) nodeClient {
	t.Helper()
	c := f.dial(t)
	c.handshake(t, "n1", "fixture-1", "")
	return c
}

func (f *sessionRig) request(ctx context.Context, method, body string) int {
	path := "/api/nodes/n1"
	if method == http.MethodPost {
		path = "/api/nodes"
	}
	req := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", "fixture-admin")
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	return w.Code
}

func (f *sessionRig) api(t *testing.T, method, body string, want int) {
	t.Helper()
	if got := f.request(f.ctx, method, body); got != want {
		t.Fatalf("%s returned %d, want %d", method, got, want)
	}
}

func (f *sessionRig) recreate(t *testing.T) {
	t.Helper()
	f.api(t, "POST", `{"id":"n1","api_key":"replacement","description":"new"}`, 201)
}

func (f *sessionRig) sessions(groups, count int) bool {
	total, n := f.h.SessionCountsForTest("n1")
	return total == groups && n == count
}

func eventually(t *testing.T, limit time.Duration, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for !ok() {
		if !time.Now().Before(deadline) {
			t.Fatalf("%s not observed within %s", what, limit)
		}
		runtime.Gosched()
	}
}

func receive[T any](t *testing.T, ch <-chan T, limit time.Duration) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(limit):
		t.Fatalf("barrier not reached within %s", limit)
		var zero T
		return zero
	}
}
