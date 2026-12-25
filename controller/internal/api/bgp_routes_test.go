package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/littlewolf9527/xsight/controller/internal/store"
)

type routeStore struct {
	store.Store
	repo routeConnectors
}

func (s routeStore) BGPConnectors() store.BGPConnectorRepo { return s.repo }

type routeConnectors struct {
	store.BGPConnectorRepo
	get func(context.Context, int) (*store.BGPConnector, error)
}

func (r routeConnectors) Get(ctx context.Context, id int) (*store.BGPConnector, error) {
	return r.get(ctx, id)
}

func requestRoutes(repo routeConnectors, id int) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	key := strconv.Itoa(id)
	c.Params = gin.Params{{Key: "id", Value: key}}
	c.Request = httptest.NewRequest(http.MethodGet, "/api/settings/bgp-connectors/"+key+"/routes", nil)
	listBGPRoutes(Dependencies{Store: routeStore{repo: repo}})(c)
	return w
}

func TestRouteQueryConcurrency(t *testing.T) {
	entered := make(chan int, 2)
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	start := time.Now()
	repo := routeConnectors{get: func(ctx context.Context, id int) (*store.BGPConnector, error) {
		if dl, ok := ctx.Deadline(); !ok || dl.Before(start.Add(25*time.Second)) || dl.After(time.Now().Add(25*time.Second)) {
			t.Error("connector lookup missing the 25 s deadline")
		}
		if id == 3 {
			t.Error("over-limit request reached connector lookup")
		}
		if id <= 2 {
			entered <- id
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return &store.BGPConnector{ID: id, VtyshPath: "/usr/bin/true"}, nil
	}}
	var wg sync.WaitGroup
	defer func() { unblock(); wg.Wait() }()
	query := func(id int) <-chan int {
		status := make(chan int, 1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			status <- requestRoutes(repo, id).Code
		}()
		return status
	}
	await := func(ch <-chan int, want int) {
		t.Helper()
		select {
		case got := <-ch:
			if got != want {
				t.Fatalf("got %d, want %d", got, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for %d", want)
		}
	}
	first := query(1)
	await(entered, 1)
	second := query(2)
	await(entered, 2)
	await(query(3), 429)
	unblock()
	await(first, 200)
	await(second, 200)
	await(query(4), 200)
	t.Log("held=2 overflow=429 completed=200,200 recovered=200")
}

func TestRouteQueryErrorRelease(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
	}{{"Lookup", 404}, {"Command", 502}} {
		t.Run(tc.name, func(t *testing.T) {
			repo := routeConnectors{get: func(ctx context.Context, id int) (*store.BGPConnector, error) {
				if id == 3 {
					return &store.BGPConnector{ID: id, VtyshPath: "/usr/bin/true"}, nil
				}
				if tc.name == "Lookup" {
					return nil, errors.New("missing connector")
				}
				return &store.BGPConnector{ID: id, VtyshPath: "/usr/bin/false"}, nil
			}}
			for i, want := range []int{tc.status, tc.status, 200} {
				if got := requestRoutes(repo, i+1).Code; got != want {
					t.Fatalf("request %d HTTP %d, want %d", i+1, got, want)
				}
			}
			t.Logf("errors=%d,%d recovered=200", tc.status, tc.status)
		})
	}
}

func TestRouteQueryOutput(t *testing.T) {
	const notice = "\n[output truncated to 1 MiB per address family]"
	const separator = "\n--- IPv6 ---\n"
	const empty = "No BGP prefixes displayed\n"
	v4, v6 := strings.Repeat("4", 1<<20), strings.Repeat("6", 1<<20)
	for _, tc := range []struct {
		name, four, six, want string
	}{
		{"IPv4", v4 + v4, "route6", v4 + separator + "route6" + notice},
		{"FinalNewline", v4 + v4, "route6\n", v4 + separator + "route6" + notice},
		{"IPv6", "route4", v6 + v6, "route4" + separator + v6 + notice},
		{"Both", v4 + v4, v6 + v6, v4 + separator + v6 + notice},
		{"ExactLimit", v4, v6, v4 + separator + v6},
		{"EmptyIPv6", "route4", empty, "route4"},
		{"TruncatedWithEmptyIPv6", v4 + v4, empty, v4 + notice},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, _ := dao12bScript(t, `case "$2" in
  "show ip bgp ipv4 unicast") cat "${0%/*}/four" ;;
  "show ip bgp ipv6 unicast") cat "${0%/*}/six" >&2 ;;
  *) exit 2 ;;
esac`)
			for file, data := range map[string]string{"four": tc.four, "six": tc.six} {
				if err := os.WriteFile(filepath.Join(filepath.Dir(path), file), []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			repo := routeConnectors{get: func(ctx context.Context, id int) (*store.BGPConnector, error) {
				return &store.BGPConnector{ID: id, VtyshPath: path}, nil
			}}
			w := requestRoutes(repo, 1)
			var result struct{ Output string }
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if w.Code != 200 || result.Output != tc.want {
				t.Fatalf("HTTP %d output bytes=%d, want 200 and %d bytes, suffix=%t", w.Code, len(result.Output), len(tc.want), strings.HasSuffix(result.Output, notice))
			}
			t.Logf("input=%d,%d output=%d truncated=%t", len(tc.four), len(tc.six), len(result.Output), strings.HasSuffix(result.Output, notice))
		})
	}
}
