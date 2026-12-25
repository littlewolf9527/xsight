package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/littlewolf9527/xsight/controller/internal/action"
	"github.com/littlewolf9527/xsight/controller/internal/store"
)

var vtyshHTTPTimeout = 25 * time.Second
var vtyshHTTPWaitDelay = 2 * time.Second
var errVtyshHTTPTimeout = errors.New("vtysh timed out")
var routeQuerySlots = make(chan struct{}, 2)

func runVtyshHTTP(ctx context.Context, path string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.WaitDelay = vtyshHTTPWaitDelay
	dl, _ := ctx.Deadline()
	budget := time.Until(dl)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return out, nil
	}
	if errors.Is(err, exec.ErrWaitDelay) && cmd.ProcessState != nil && cmd.ProcessState.Success() {
		err = nil
	} else if ctx.Err() == context.DeadlineExceeded {
		err = fmt.Errorf("%w after %s: %w", errVtyshHTTPTimeout, budget, err)
	}
	return out, err
}

func listBGPConnectors(deps Dependencies) gin.HandlerFunc {
	return func(c *gin.Context) {
		list, err := deps.Store.BGPConnectors().List(c)
		if err != nil {
			dbError(c, "", err)
			return
		}
		ok(c, list)
	}
}

func getBGPConnector(deps Dependencies) gin.HandlerFunc {
	return func(c *gin.Context) {
		id, _ := strconv.Atoi(c.Param("id"))
		conn, err := deps.Store.BGPConnectors().Get(c, id)
		if err != nil {
			errResponse(c, http.StatusNotFound, "bgp connector not found")
			return
		}
		ok(c, conn)
	}
}

func createBGPConnector(deps Dependencies) gin.HandlerFunc {
	return func(c *gin.Context) {
		var req struct {
			Name          string `json:"name" binding:"required"`
			VtyshPath     string `json:"vtysh_path"`
			BGPASN        *int64 `json:"bgp_asn"`
			AddressFamily string `json:"address_family"`
			Enabled       *bool  `json:"enabled"`
			Description   string `json:"description"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			errResponse(c, http.StatusBadRequest, err.Error())
			return
		}
		if req.BGPASN == nil {
			errResponse(c, http.StatusBadRequest, "bgp_asn is required")
			return
		}
		if *req.BGPASN < 1 || *req.BGPASN > 4294967295 {
			errResponse(c, http.StatusBadRequest, fmt.Sprintf("bgp_asn must be between 1 and 4294967295, got %d", *req.BGPASN))
			return
		}
		if req.VtyshPath == "" {
			req.VtyshPath = "/usr/bin/vtysh"
		}
		// address_family is now auto-detected from the prefix at execution time.
		// Field kept for backward compatibility but not enforced.
		if req.AddressFamily == "" {
			req.AddressFamily = "auto"
		}
		enabled := true
		if req.Enabled != nil {
			enabled = *req.Enabled
		}
		conn := &store.BGPConnector{
			Name:          req.Name,
			VtyshPath:     req.VtyshPath,
			BGPASN:        int(*req.BGPASN),
			AddressFamily: req.AddressFamily,
			Enabled:       enabled,
			Description:   req.Description,
		}
		id, err := deps.Store.BGPConnectors().Create(c, conn)
		if err != nil {
			dbError(c, "", err)
			return
		}
		conn.ID = id
		publishAfterChange(c, deps, "bgp_connector", strconv.Itoa(id), "create", makeDiff(nil, conn))
		created(c, gin.H{"id": id})
	}
}

func updateBGPConnector(deps Dependencies) gin.HandlerFunc {
	return func(c *gin.Context) {
		id, _ := strconv.Atoi(c.Param("id"))
		conn, err := deps.Store.BGPConnectors().Get(c, id)
		if err != nil {
			errResponse(c, http.StatusNotFound, "bgp connector not found")
			return
		}
		var req struct {
			Name          string  `json:"name"`
			VtyshPath     string  `json:"vtysh_path"`
			BGPASN        *int64  `json:"bgp_asn"`
			AddressFamily string  `json:"address_family"`
			Enabled       *bool   `json:"enabled"`
			Description   *string `json:"description"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			errResponse(c, http.StatusBadRequest, err.Error())
			return
		}
		old := *conn // snapshot before mutation
		if req.Name != "" {
			conn.Name = req.Name
		}
		if req.VtyshPath != "" {
			conn.VtyshPath = req.VtyshPath
		}
		if req.BGPASN != nil {
			conn.BGPASN = int(*req.BGPASN)
		}
		if conn.BGPASN < 1 || conn.BGPASN > 4294967295 {
			errResponse(c, http.StatusBadRequest, fmt.Sprintf("bgp_asn must be between 1 and 4294967295, got %d", conn.BGPASN))
			return
		}
		if req.AddressFamily != "" {
			conn.AddressFamily = req.AddressFamily
		}
		if req.Enabled != nil {
			conn.Enabled = *req.Enabled
		}
		if req.Description != nil {
			conn.Description = *req.Description
		}
		if err := deps.Store.BGPConnectors().Update(c, conn); err != nil {
			dbError(c, "", err)
			return
		}
		if conn.Enabled && deps.ActionEngine != nil {
			go deps.ActionEngine.SweepEnabledBGPConnector(id)
		}
		publishAfterChange(c, deps, "bgp_connector", strconv.Itoa(id), "update", makeDiff(old, conn))
		ok(c, gin.H{"ok": true})
	}
}

func deleteBGPConnector(deps Dependencies) gin.HandlerFunc {
	return func(c *gin.Context) {
		id, _ := strconv.Atoi(c.Param("id"))
		// In-use guard: reject if any response action references this connector
		count, err := deps.Store.Responses().CountActionsByBGPConnector(c, id)
		if err != nil {
			dbError(c, "", err)
			return
		}
		if count > 0 {
			errResponse(c, http.StatusConflict, fmt.Sprintf("connector in use by %d action(s)", count))
			return
		}
		live, err := deps.Store.BGPAnnouncements().CountLiveByConnector(c, id)
		if err != nil {
			dbError(c, "", err)
			return
		}
		if live > 0 {
			errResponse(c, http.StatusConflict, fmt.Sprintf("connector still has %d announcements in FRR-relevant states", live))
			return
		}
		old, _ := deps.Store.BGPConnectors().Get(c, id)
		if err := deps.Store.BGPConnectors().Delete(c, id); err != nil {
			dbError(c, "", err)
			return
		}
		if old != nil {
			publishAfterChange(c, deps, "bgp_connector", strconv.Itoa(id), "delete", makeDiff(old, nil))
		}
		ok(c, gin.H{"ok": true})
	}
}

// listBGPRoutes returns the current BGP RIB for the connector's address family.
func listBGPRoutes(deps Dependencies) gin.HandlerFunc {
	return func(c *gin.Context) {
		select {
		case routeQuerySlots <- struct{}{}:
			defer func() { <-routeQuerySlots }()
		default:
			errResponse(c, http.StatusTooManyRequests, "too many concurrent route queries")
			return
		}
		ctx, cancel := context.WithTimeout(c.Request.Context(), vtyshHTTPTimeout)
		defer cancel()
		id, _ := strconv.Atoi(c.Param("id"))
		conn, err := deps.Store.BGPConnectors().Get(ctx, id)
		if err != nil {
			if ctx.Err() == context.DeadlineExceeded {
				errResponse(c, http.StatusGatewayTimeout, "route query timed out")
				return
			}
			errResponse(c, http.StatusNotFound, "bgp connector not found")
			return
		}
		// Show both IPv4 and IPv6 BGP RIB — partial success is OK
		run := func(command string, out *action.CappedBuffer) error {
			cmd := exec.CommandContext(ctx, conn.VtyshPath, "-c", command)
			cmd.WaitDelay = vtyshHTTPWaitDelay
			cmd.Stdout, cmd.Stderr = out, out
			dl, _ := ctx.Deadline()
			budget := time.Until(dl)
			err := cmd.Run()
			if err == nil || errors.Is(err, exec.ErrWaitDelay) && cmd.ProcessState != nil && cmd.ProcessState.Success() {
				return nil
			}
			if ctx.Err() == context.DeadlineExceeded {
				return fmt.Errorf("%w after %s: %w", errVtyshHTTPTimeout, budget, err)
			}
			return err
		}
		out4, out6 := action.NewCappedBuffer(1<<20), action.NewCappedBuffer(1<<20)
		var err4, err6 error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			err4 = run("show ip bgp ipv4 unicast", out4)
		}()
		go func() {
			defer wg.Done()
			err6 = run("show ip bgp ipv6 unicast", out6)
		}()
		wg.Wait()
		if err4 != nil && err6 != nil {
			errResponse(c, http.StatusBadGateway, fmt.Sprintf("vtysh failed: ipv4=%v ipv6=%v", err4, err6))
			return
		}
		var combined string
		if err4 == nil {
			combined += string(out4.Bytes())
		}
		if err6 == nil && len(out6.Bytes()) > 0 && !strings.Contains(string(out6.Bytes()), "No BGP prefixes displayed") {
			if combined != "" {
				combined += "\n--- IPv6 ---\n"
			}
			combined += string(out6.Bytes())
		}
		if out4.Truncated || out6.Truncated {
			if combined != "" && !strings.HasSuffix(combined, "\n") {
				combined += "\n"
			}
			combined += "[output truncated to 1 MiB per address family]"
		}
		ok(c, gin.H{"output": combined})
	}
}

// testBGPConnector runs "vtysh -c 'show bgp summary'" to verify FRR connectivity.
func testBGPConnector(deps Dependencies) gin.HandlerFunc {
	return func(c *gin.Context) {
		ctx, cancel := context.WithTimeout(c, vtyshHTTPTimeout)
		defer cancel()
		id, _ := strconv.Atoi(c.Param("id"))
		conn, err := deps.Store.BGPConnectors().Get(c, id)
		if err != nil {
			errResponse(c, http.StatusNotFound, "bgp connector not found")
			return
		}
		out, err := runVtyshHTTP(ctx, conn.VtyshPath, "-c", "show bgp summary")
		if err != nil {
			errResponse(c, http.StatusBadGateway, fmt.Sprintf("vtysh failed: %v\n%s", err, strings.TrimSpace(string(out))))
			return
		}
		ok(c, gin.H{"ok": true, "output": string(out)})
	}
}
