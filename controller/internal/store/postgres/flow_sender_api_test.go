package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/littlewolf9527/xsight/controller/internal/api"
	"github.com/littlewolf9527/xsight/controller/internal/ingestion"
	"github.com/littlewolf9527/xsight/controller/internal/store"
)

func senderMemory() *feMemory {
	return &feMemory{
		listeners: map[int]store.FlowListener{1: {ID: 1}, 2: {ID: 2}},
		sources: map[int]store.FlowSource{
			1: {ID: 1, ListenerID: 1, Name: "agent", DeviceIP: "192.0.2.1/32", SampleMode: "auto",
				SenderIP: "198.51.100.1", VerifySender: true, Enabled: true},
		},
		seq: map[string]int{"source": 1},
	}
}

func senderRequest(t *testing.T, router http.Handler, method, path string, body map[string]any, status int) map[string]json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	req.Header.Set("X-API-Key", feAPIKey)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != status {
		t.Fatalf("%s %s status=%d want=%d body=%s", method, path, w.Code, status, w.Body)
	}
	var row map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &row); err != nil {
		t.Fatal(err)
	}
	return row
}

func checkSenderResponse(t *testing.T, router http.Handler, path, name, sender string, verify bool) {
	t.Helper()
	row := senderRequest(t, router, "GET", path, nil, 200)
	adPGJSON(t, "name", row["name"], name)
	adPGJSON(t, "sender_ip", row["sender_ip"], sender)
	adPGJSON(t, "verify_sender", row["verify_sender"], verify)
	adPGJSON(t, "enabled", row["enabled"], true)
}

func TestFlowSenderPOST(t *testing.T) {
	for _, tc := range []struct {
		name   string
		fields map[string]any
		sender string
		verify bool
	}{
		{"Omitted", nil, "", true},
		{"Null", map[string]any{"sender_ip": nil, "verify_sender": nil}, "", true},
		{"False", map[string]any{"verify_sender": false}, "", false},
		{"Mapped", map[string]any{"sender_ip": "::ffff:198.51.100.2", "verify_sender": true}, "198.51.100.2", true},
		{"IPv6", map[string]any{"sender_ip": "2001:0DB8:0:0::2", "verify_sender": false}, "2001:db8::2", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			router := api.NewRouter(api.Dependencies{Store: senderMemory(), APIKey: feAPIKey})
			body := map[string]any{"name": "new", "listener_id": 1, "device_ip": "192.0.2.2"}
			maps.Copy(body, tc.fields)
			row := senderRequest(t, router, "POST", "/api/flow-sources", body, 201)
			adPGJSON(t, "id", row["id"], 2)
			checkSenderResponse(t, router, "/api/flow-sources/2", "new", tc.sender, tc.verify)
		})
	}
}

func TestFlowSenderPUT(t *testing.T) {
	for _, tc := range []struct {
		name   string
		fields map[string]any
		sender string
		verify bool
	}{
		{"OmitSender", map[string]any{"verify_sender": false}, "198.51.100.1", false},
		{"OmitVerify", map[string]any{"sender_ip": "::ffff:198.51.100.2"}, "198.51.100.2", true},
		{"OmitBoth", nil, "198.51.100.1", true},
		{"NullSender", map[string]any{"sender_ip": nil, "verify_sender": false}, "198.51.100.1", false},
		{"NullVerify", map[string]any{"sender_ip": "2001:0DB8::2", "verify_sender": nil}, "2001:db8::2", true},
		{"NullBoth", map[string]any{"sender_ip": nil, "verify_sender": nil}, "198.51.100.1", true},
		{"ClearSender", map[string]any{"sender_ip": "", "verify_sender": true}, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			router := api.NewRouter(api.Dependencies{Store: senderMemory(), APIKey: feAPIKey})
			body := map[string]any{"name": "edited", "device_ip": "192.0.2.1", "sample_mode": "none"}
			maps.Copy(body, tc.fields)
			senderRequest(t, router, "PUT", "/api/flow-sources/1", body, 200)
			checkSenderResponse(t, router, "/api/flow-sources/1", "edited", tc.sender, tc.verify)
		})
	}
}

func TestFlowSenderInvalidAddress(t *testing.T) {
	for _, tc := range []struct{ name, method, path, invalid string }{
		{"POST", "POST", "/api/flow-sources", "198.51.100.3/32"},
		{"PUT", "PUT", "/api/flow-sources/1", "invalid"},
		{"Zone", "PUT", "/api/flow-sources/1", "2001:db8::1%eth0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mem := senderMemory()
			router := api.NewRouter(api.Dependencies{Store: mem, APIKey: feAPIKey})
			body := map[string]any{"name": "invalid", "listener_id": 1, "device_ip": "192.0.2.3", "sample_mode": "auto", "sender_ip": tc.invalid}
			row := senderRequest(t, router, tc.method, tc.path, body, 400)
			adPGJSON(t, "error", row["error"], "sender_ip must be a valid IPv4 or IPv6 address")
			if len(mem.sources) != 1 {
				t.Fatal("invalid source was inserted")
			}
			checkSenderResponse(t, router, "/api/flow-sources/1", "agent", "198.51.100.1", true)
		})
	}
}

func TestFlowSenderRequiredPUTFields(t *testing.T) {
	for _, key := range []string{"name", "device_ip", "sample_mode"} {
		t.Run(key, func(t *testing.T) {
			router := api.NewRouter(api.Dependencies{Store: senderMemory(), APIKey: feAPIKey})
			body := map[string]any{"name": "edit", "device_ip": "192.0.2.3", "sample_mode": "auto", "verify_sender": false}
			delete(body, key)
			senderRequest(t, router, "PUT", "/api/flow-sources/1", body, 400)
			checkSenderResponse(t, router, "/api/flow-sources/1", "agent", "198.51.100.1", true)
		})
	}
}

func TestFlowSenderDeviceConflict(t *testing.T) {
	for _, tc := range []struct {
		name, stored, requested string
		status                  int
		message                 string
	}{
		{"IPv4", "192.0.2.2/32", "192.0.2.2", 409, "already exists"},
		{"MappedRequest", "192.0.2.2/32", "::ffff:192.0.2.2", 400, "device_ip already exists on this listener"},
		{"MappedStored", "::ffff:192.0.2.2/128", "192.0.2.2", 400, "device_ip already exists on this listener"},
		{"IPv6", "2001:db8::2/128", "2001:0DB8:0:0::2", 409, "already exists"},
	} {
		for _, method := range []string{"POST", "PUT"} {
			t.Run(method+tc.name, func(t *testing.T) {
				mem := senderMemory()
				mem.sources[2] = store.FlowSource{ID: 2, ListenerID: 1, DeviceIP: tc.stored}
				mem.seq["source"] = 2
				router := api.NewRouter(api.Dependencies{Store: mem, APIKey: feAPIKey})
				path := "/api/flow-sources"
				if method == "PUT" {
					path += "/1"
				}
				body := map[string]any{"listener_id": 1, "name": "duplicate", "device_ip": tc.requested, "sample_mode": "auto"}
				row := senderRequest(t, router, method, path, body, tc.status)
				adPGJSON(t, "error", row["error"], tc.message)
				wantSeq := 2
				if method == "POST" && tc.status == 409 {
					wantSeq++
				}
				if got := mem.seq["source"]; got != wantSeq {
					t.Errorf("source sequence=%d, want %d", got, wantSeq)
				}
				if len(mem.sources) != 2 || mem.sources[1].DeviceIP != "192.0.2.1/32" || mem.sources[2].DeviceIP != tc.stored {
					t.Fatal("duplicate request changed stored devices")
				}
			})
		}
	}
}

func TestFlowSenderDifferentListener(t *testing.T) {
	router := api.NewRouter(api.Dependencies{Store: senderMemory(), APIKey: feAPIKey})
	body := map[string]any{"listener_id": 2, "name": "second", "device_ip": "::ffff:192.0.2.1", "verify_sender": true}
	senderRequest(t, router, "POST", "/api/flow-sources", body, 201)
	checkSenderResponse(t, router, "/api/flow-sources/2", "second", "", true)
}

type senderConcurrentStore struct {
	*feMemory
	store.FlowSourceRepo
	ready, inserting chan struct{}
	release          <-chan struct{}
}

func (s *senderConcurrentStore) FlowSources() store.FlowSourceRepo {
	s.ready <- struct{}{}
	return s
}

func (s *senderConcurrentStore) Create(ctx context.Context, source *store.FlowSource) (int, error) {
	if source.DeviceIP == "192.0.2.2" {
		close(s.inserting)
		<-s.release
	}
	return s.FlowSourceRepo.Create(ctx, source)
}

func TestFlowSenderConcurrentCreate(t *testing.T) {
	mem := senderMemory()
	ctx, release := context.WithCancel(t.Context())
	defer release()
	s := &senderConcurrentStore{
		feMemory: mem, FlowSourceRepo: mem.FlowSources(),
		ready: make(chan struct{}), inserting: make(chan struct{}), release: ctx.Done(),
	}
	router := api.NewRouter(api.Dependencies{Store: s, APIKey: feAPIKey})
	post := func(device string) <-chan int {
		t.Helper()
		result := make(chan int, 1)
		go func() {
			body := fmt.Sprintf(`{"name":"agent","listener_id":1,"device_ip":%q}`, device)
			req := httptest.NewRequest("POST", "/api/flow-sources", strings.NewReader(body))
			req.Header.Set("X-API-Key", feAPIKey)
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)
			result <- w.Code
		}()
		select {
		case <-s.ready:
		case code := <-result:
			t.Fatalf("POST returned %d before reaching the source repository", code)
		case <-time.After(5 * time.Second):
			t.Fatal("POST did not reach the source repository")
		}
		return result
	}
	first := post("192.0.2.2")
	select {
	case <-s.inserting:
	case <-time.After(5 * time.Second):
		t.Fatal("first POST did not reach Create")
	}
	// The first check has completed, but its row is still invisible. The second
	// request must stay blocked until the first insert is released.
	second := post("::ffff:192.0.2.2")
	select {
	case code := <-second:
		release()
		t.Fatalf("mapped POST finished before the first insert: status=%d/%d", <-first, code)
	case <-time.After(time.Second):
		release()
	}
	if a, b := <-first, <-second; a != 201 || b != 400 || len(mem.sources) != 2 {
		t.Fatalf("concurrent writes: status=%d/%d sources=%d, want 201/400 and 2 sources", a, b, len(mem.sources))
	}
}

func TestFlowSenderLegacyConflict(t *testing.T) {
	mem := senderMemory()
	mem.sources[2] = store.FlowSource{ID: 2, ListenerID: 1, DeviceIP: "::ffff:192.0.2.1/128"}
	router := api.NewRouter(api.Dependencies{Store: mem, APIKey: feAPIKey})
	body := map[string]any{"name": "renamed", "device_ip": "192.0.2.1", "sample_mode": "auto", "verify_sender": false, "sender_ip": ""}
	senderRequest(t, router, "PUT", "/api/flow-sources/1", body, 200)
	checkSenderResponse(t, router, "/api/flow-sources/1", "renamed", "", false)
	if mem.sources[2].DeviceIP != "::ffff:192.0.2.1/128" {
		t.Fatal("existing conflict was modified")
	}
}

func checkLegacySenderAPI(t *testing.T, s store.Store, id int) {
	t.Helper()
	router := api.NewRouter(api.Dependencies{Store: s, APIKey: feAPIKey})
	path := fmt.Sprintf("/api/flow-sources/%d", id)
	checkSenderResponse(t, router, path, "legacy", "", false)
	body := map[string]any{"name": "edited", "device_ip": "192.0.2.1", "sample_mode": "auto"}
	senderRequest(t, router, "PUT", path, body, 200)
	checkSenderResponse(t, router, path, "edited", "", false)
	body["sender_ip"], body["verify_sender"] = "2001:db8::20", true
	senderRequest(t, router, "PUT", path, body, 200)
	checkSenderResponse(t, router, path, "edited", "2001:db8::20", true)
	delete(body, "sender_ip")
	delete(body, "verify_sender")
	body["name"] = "retained"
	senderRequest(t, router, "PUT", path, body, 200)
	checkSenderResponse(t, router, path, "retained", "2001:db8::20", true)
}

func TestFlowSenderLegacyAPI(t *testing.T) {
	mem := senderMemory()
	mem.sources[1] = store.FlowSource{ID: 1, ListenerID: 1, Name: "legacy", DeviceIP: "192.0.2.1/32", SampleMode: "auto", Enabled: true}
	checkLegacySenderAPI(t, mem, 1)
}

func TestFlowSenderNodeStatus(t *testing.T) {
	mem := senderMemory()
	mem.nodes = map[string]store.Node{"n1": {ID: "n1", Mode: "flow"}}
	state := ingestion.NewNodeState()
	router := api.NewRouter(api.Dependencies{Store: mem, APIKey: feAPIKey, NodeState: state})
	var report struct {
		Sources []ingestion.SourceStatus `json:"sources"`
	}
	if err := json.Unmarshal([]byte(`{"sources":[{"listen_addr":":6343","device_ip":"192.0.2.1","sender_mismatch":7,"last_mismatch_ip":"198.51.100.3"},{"device_ip":"192.0.2.2"}]}`), &report); err != nil {
		t.Fatal(err)
	}
	state.UpdateSourceStatuses("n1", report.Sources)
	row := senderRequest(t, router, "GET", "/api/nodes/n1/status", nil, 200)
	var sources []map[string]json.RawMessage
	if err := json.Unmarshal(row["source_statuses"], &sources); err != nil || len(sources) != 2 {
		t.Fatalf("source_statuses=%s err=%v", row["source_statuses"], err)
	}
	for i, want := range []struct {
		addr  string
		count int
		ip    string
	}{{":6343", 7, "198.51.100.3"}, {"", 0, ""}} {
		adPGJSON(t, "listen_addr", sources[i]["listen_addr"], want.addr)
		adPGJSON(t, "sender_mismatch", sources[i]["sender_mismatch"], want.count)
		adPGJSON(t, "last_mismatch_ip", sources[i]["last_mismatch_ip"], want.ip)
	}
}
