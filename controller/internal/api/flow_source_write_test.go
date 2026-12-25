package api

import (
	"context"
	"errors"
	"io"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/littlewolf9527/xsight/controller/internal/store"
)

type sourceWriteStore struct {
	store.Store
	store.FlowSourceRepo
	mu       sync.Mutex
	rows     []store.FlowSource
	ready    chan struct{}
	onGet    func()
	onList   func(context.Context, int) error
	onUpdate func()
}

type sourceWriteListeners struct{ store.FlowListenerRepo }

func (sourceWriteListeners) Get(_ context.Context, id int) (*store.FlowListener, error) {
	return &store.FlowListener{ID: id}, nil
}

func (s *sourceWriteStore) FlowListeners() store.FlowListenerRepo { return sourceWriteListeners{} }
func (s *sourceWriteStore) FlowSources() store.FlowSourceRepo {
	s.ready <- struct{}{}
	return s
}

func (s *sourceWriteStore) Get(_ context.Context, id int) (*store.FlowSource, error) {
	if s.onGet != nil {
		s.onGet()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if id < 1 || id > len(s.rows) {
		return nil, errors.New("source missing")
	}
	row := s.rows[id-1]
	return &row, nil
}

func (s *sourceWriteStore) List(ctx context.Context, listener int) ([]store.FlowSource, error) {
	if s.onList != nil {
		if err := s.onList(ctx, listener); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var rows []store.FlowSource
	for _, v := range s.rows {
		if v.ListenerID == listener {
			rows = append(rows, v)
		}
	}
	return rows, nil
}

func (s *sourceWriteStore) Update(_ context.Context, row *store.FlowSource) error {
	if s.onUpdate != nil {
		s.onUpdate()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rows[row.ID-1] = *row
	return nil
}

func (s *sourceWriteStore) Create(_ context.Context, row *store.FlowSource) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := *row
	v.ID = len(s.rows) + 1
	s.rows = append(s.rows, v)
	return v.ID, nil
}

func newSourceWrites() (*sourceWriteStore, *gin.Engine) {
	s := &sourceWriteStore{ready: make(chan struct{}, 4), rows: []store.FlowSource{{ID: 1, ListenerID: 1, Name: "before", DeviceIP: "192.0.2.1", SampleMode: "auto", Enabled: true}}}
	r := gin.New()
	deps := Dependencies{Store: s}
	r.PUT("/sources/:id", updateFlowSource(deps))
	r.POST("/sources", createFlowSource(deps))
	return s, r
}

func startSourceWrite(ctx context.Context, r *gin.Engine, method string, body io.Reader) <-chan int {
	path := "/sources"
	if method == "PUT" {
		path += "/1"
	}
	req := httptest.NewRequestWithContext(ctx, method, path, body)
	req.Header.Set("Content-Type", "application/json")
	done := make(chan int, 1)
	go func() {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		done <- w.Code
	}()
	return done
}

func awaitSourceWrite[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatal("source request stalled")
	}
	var zero T
	return zero
}

func TestFlowSourceLegacyPutKeepsSender(t *testing.T) {
	s, r := newSourceWrites()
	s.onGet = func() {
		if flowSourceWriteMu.TryLock() {
			flowSourceWriteMu.Unlock()
			t.Error("source read outside the write lock")
		}
	}
	// Keep the legacy body open until the explicit sender update has committed.
	reader, writer := io.Pipe()
	defer writer.Close()
	legacy := startSourceWrite(t.Context(), r, "PUT", reader)
	if _, err := io.WriteString(writer, `{"name":"legacy","device_ip":"192.0.2.1","sample_mode":"auto"}`); err != nil {
		t.Fatal(err)
	}
	strict := startSourceWrite(t.Context(), r, "PUT", strings.NewReader(`{"name":"strict","device_ip":"192.0.2.1","sample_mode":"auto","verify_sender":true,"sender_ip":"198.51.100.8"}`))
	if got := awaitSourceWrite(t, strict); got != 200 {
		t.Fatalf("strict PUT=%d", got)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if got := awaitSourceWrite(t, legacy); got != 200 {
		t.Fatalf("legacy PUT=%d", got)
	}
	row := s.rows[0]
	if row.Name != "legacy" || !row.Enabled || !row.VerifySender || row.SenderIP != "198.51.100.8" {
		t.Fatalf("legacy PUT lost fields: %+v", row)
	}
	t.Logf("PUT=200/200 verify=%t sender=%s", row.VerifySender, row.SenderIP)
}

func TestFlowSourceMappedCreateDuringUpdate(t *testing.T) {
	s, r := newSourceWrites()
	entered := make(chan struct{})
	ctx, release := context.WithCancel(t.Context())
	defer release()
	s.onUpdate = func() { close(entered); <-ctx.Done() }
	put := startSourceWrite(t.Context(), r, "PUT", strings.NewReader(`{"name":"moved","device_ip":"192.0.2.2","sample_mode":"auto"}`))
	awaitSourceWrite(t, s.ready)
	awaitSourceWrite(t, entered)
	post := startSourceWrite(t.Context(), r, "POST", strings.NewReader(`{"name":"alias","listener_id":1,"device_ip":"::ffff:192.0.2.2"}`))
	awaitSourceWrite(t, s.ready)
	if flowSourceWriteMu.TryLock() {
		flowSourceWriteMu.Unlock()
		t.Error("update did not retain the write lock through persistence")
	}
	release()
	a, b := awaitSourceWrite(t, put), awaitSourceWrite(t, post)
	if a != 200 || b != 400 || len(s.rows) != 1 || s.rows[0].DeviceIP != "192.0.2.2" {
		t.Fatalf("PUT=%d POST=%d rows=%v", a, b, s.rows)
	}
	t.Logf("PUT=%d POST=%d rows=%d", a, b, len(s.rows))
}

func TestFlowSourceCancelBlockedList(t *testing.T) {
	s, r := newSourceWrites()
	entered := make(chan struct{})
	stop, release := context.WithCancel(t.Context())
	defer release()
	s.onList = func(ctx context.Context, id int) error {
		if id != 1 {
			return nil
		}
		close(entered)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-stop.Done():
			return errors.New("test stopped")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	blocked := startSourceWrite(ctx, r, "POST", strings.NewReader(`{"name":"blocked","listener_id":1,"device_ip":"192.0.2.2"}`))
	awaitSourceWrite(t, s.ready)
	awaitSourceWrite(t, entered)
	next := startSourceWrite(t.Context(), r, "POST", strings.NewReader(`{"name":"next","listener_id":2,"device_ip":"192.0.2.2"}`))
	awaitSourceWrite(t, s.ready)
	cancel()
	if got := awaitSourceWrite(t, next); got != 201 {
		t.Fatalf("other listener POST=%d", got)
	}
	if got := awaitSourceWrite(t, blocked); got != 408 || len(s.rows) != 2 || s.rows[1].ListenerID != 2 {
		t.Fatalf("canceled POST=%d rows=%v", got, s.rows)
	}
	t.Log("List canceled, other listener POST=201")
}

func TestFlowSourceCanceledWhileWaiting(t *testing.T) {
	s, r := newSourceWrites()
	s.onGet = func() { t.Error("canceled PUT reached Get") }
	s.onList = func(context.Context, int) error { t.Error("canceled POST reached List"); return nil }
	flowSourceWriteMu.Lock()
	unlock := sync.OnceFunc(flowSourceWriteMu.Unlock)
	defer unlock()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	put := startSourceWrite(ctx, r, "PUT", strings.NewReader(`{"name":"edit","device_ip":"192.0.2.1","sample_mode":"auto"}`))
	post := startSourceWrite(ctx, r, "POST", strings.NewReader(`{"name":"create","listener_id":1,"device_ip":"192.0.2.2"}`))
	awaitSourceWrite(t, s.ready)
	awaitSourceWrite(t, s.ready)
	cancel()
	unlock()
	a, b := awaitSourceWrite(t, put), awaitSourceWrite(t, post)
	if a != 408 || b != 408 {
		t.Fatalf("canceled PUT=%d POST=%d", a, b)
	}
	if len(s.rows) != 1 || s.rows[0].Name != "before" {
		t.Fatalf("canceled writes changed rows: %v", s.rows)
	}
}

func TestFlowSourcePutReadAndLookupErrors(t *testing.T) {
	s, r := newSourceWrites()
	body := io.MultiReader(strings.NewReader(`{"name":"edit","device_ip":"192.0.2.1","sample_mode":"auto"}`), iotest.ErrReader(io.ErrUnexpectedEOF))
	if got := awaitSourceWrite(t, startSourceWrite(t.Context(), r, "PUT", body)); got != 400 || len(s.ready) != 0 || s.rows[0].Name != "before" {
		t.Fatalf("body read failure: status=%d repository calls=%d", got, len(s.ready))
	}
	s.rows = nil
	if got := awaitSourceWrite(t, startSourceWrite(t.Context(), r, "PUT", strings.NewReader("{"))); got != 404 {
		t.Fatalf("missing source with invalid JSON: HTTP %d", got)
	}
}
