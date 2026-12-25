package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/littlewolf9527/xsight/controller/internal/store"
)

func TestRouteQueryLookupDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		repo := routeConnectors{get: func(ctx context.Context, id int) (*store.BGPConnector, error) {
			<-ctx.Done()
			if ctx.Err() != context.DeadlineExceeded {
				t.Fatalf("lookup canceled without deadline: %v", ctx.Err())
			}
			return nil, errors.New("lookup interrupted")
		}}
		for i := 1; i <= cap(routeQuerySlots)+1; i++ {
			w := requestRoutes(repo, i)
			var result struct{ Error string }
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || w.Code != 504 || result.Error != "route query timed out" || len(routeQuerySlots) != 0 {
				t.Fatalf("lookup %d: HTTP %d error=%q slots held=%d", i, w.Code, result.Error, len(routeQuerySlots))
			}
		}
		t.Logf("timeouts=%d HTTP=504 slots held=%d", cap(routeQuerySlots)+1, len(routeQuerySlots))
	})
}

func TestRouteQueryHeldPipes(t *testing.T) {
	for _, tc := range []struct {
		name           string
		v4, v6, status int
		output         string
	}{
		{"Success", 0, 0, 200, "route4\n--- IPv6 ---\nroute6"},
		{"BothFailed", 3, 4, 502, ""},
		{"IPv4Failed", 3, 0, 200, "route6"},
		{"IPv6Failed", 0, 4, 200, "route4"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := vtyshHTTPWaitDelay
			vtyshHTTPWaitDelay = 200 * time.Millisecond
			t.Cleanup(func() { vtyshHTTPWaitDelay = before })
			// The child inherits the output pipe until the fixture reaps it.
			path, _ := dao12bScript(t, fmt.Sprintf(`sleep 30 &
case "$2" in
  "show ip bgp ipv4 unicast") printf route4; exit %d ;;
  "show ip bgp ipv6 unicast") printf route6; exit %d ;;
  *) exit 99 ;;
esac`, tc.v4, tc.v6))
			repo := routeConnectors{get: func(ctx context.Context, id int) (*store.BGPConnector, error) {
				return &store.BGPConnector{ID: id, VtyshPath: path}, nil
			}}
			var status int
			var result struct{ Output, Error string }
			var err error
			_, timely := dao12bAwait(t, path, 5*time.Second, func() {
				w := requestRoutes(repo, 1)
				status = w.Code
				err = json.Unmarshal(w.Body.Bytes(), &result)
			})
			if !timely || err != nil || status != tc.status || result.Output != tc.output {
				t.Fatalf("timely=%t HTTP=%d output=%q error=%q decode=%v", timely, status, result.Output, result.Error, err)
			}
			if status == 502 && (!strings.Contains(result.Error, "ipv4=exit status 3") || !strings.Contains(result.Error, "ipv6=exit status 4")) {
				t.Fatalf("missing address family exit codes: %q", result.Error)
			}
			t.Logf("exit=%d/%d HTTP=%d output=%q", tc.v4, tc.v6, status, result.Output)
		})
	}
}
