// Package api implements the REST API for the xSight Controller.
package api

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/gin-contrib/gzip"
	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/littlewolf9527/xsight/controller/internal/action"
	"github.com/littlewolf9527/xsight/controller/internal/configpub"
	"github.com/littlewolf9527/xsight/controller/internal/engine/baseline"
	"github.com/littlewolf9527/xsight/controller/internal/engine/threshold"
	"github.com/littlewolf9527/xsight/controller/internal/ingestion"
	"github.com/littlewolf9527/xsight/controller/internal/store"
	"github.com/littlewolf9527/xsight/controller/internal/tracker"
)

// Dependencies holds all dependencies injected into the API layer.
type Dependencies struct {
	Store         store.Store
	ConfigPub     *configpub.Publisher
	NodeState     *ingestion.NodeState
	NodeSessions  *ingestion.GRPCHandler
	ThreshTree    *threshold.Tree
	Tracker       *tracker.Tracker
	BaselineCalc  *baseline.Calculator
	ProfileEngine *baseline.ProfileEngine
	ActionEngine  *action.Engine
	APIKey        string
	JWTSecret     string
	FlowLogsDays  int // flow_logs retention days, exposed to API for expired hint
}

// NewRouter creates and returns a configured gin.Engine.
func NewRouter(deps Dependencies) *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	// Disable trailing-slash redirects — they conflict with SPA client-side routing
	// (e.g. /settings/xdrop-connectors → 301 → /settings/ → redirect loop)
	r.RedirectTrailingSlash = false
	r.RedirectFixedPath = false
	r.Use(gin.Recovery())
	r.Use(securityHeaders)
	r.Use(gzip.Gzip(gzip.DefaultCompression))

	// Public endpoints
	lim := newLoginLimiter(time.Now, loginMaxKeys)
	r.POST("/api/login", limitBody(64<<10), loginHandler(deps, lim))
	// Prometheus scrape endpoint — unauthenticated by convention (rely on
	// network-level isolation, same as kube-apiserver/etcd/etc.). Uses the
	// default registry which metrics.Register() populates at startup, so
	// Go runtime + process metrics are included automatically.
	r.GET("/metrics", gin.WrapH(promhttp.Handler()))

	// API group — requires auth
	api := r.Group("/api")
	api.Use(authMiddleware(deps.APIKey, deps.JWTSecret, deps.Store), requireAdminForWrites(), limitBody(4<<20))
	{
		// Users
		api.GET("/users", listUsers(deps))
		api.POST("/users", createUser(deps))
		api.PUT("/users/:id", updateUser(deps))
		api.DELETE("/users/:id", deleteUser(deps))

		// Nodes
		api.GET("/nodes", listNodes(deps))
		api.POST("/nodes", createNode(deps))
		api.GET("/nodes/:id", getNode(deps))
		api.PUT("/nodes/:id", updateNode(deps))
		api.DELETE("/nodes/:id", deleteNode(deps))
		api.GET("/nodes/:id/status", getNodeStatus(deps))

		// Prefixes
		api.GET("/prefixes", listPrefixes(deps))
		api.POST("/prefixes", createPrefix(deps))
		api.GET("/prefixes/:id", getPrefix(deps))
		api.PUT("/prefixes/:id", updatePrefix(deps))
		api.DELETE("/prefixes/:id", deletePrefix(deps))

		// Threshold Templates
		api.GET("/threshold-templates", listTemplates(deps))
		api.POST("/threshold-templates", createTemplate(deps))
		api.GET("/threshold-templates/:id", getTemplate(deps))
		api.PUT("/threshold-templates/:id", updateTemplate(deps))
		api.DELETE("/threshold-templates/:id", deleteTemplate(deps))
		api.POST("/threshold-templates/:id/duplicate", duplicateTemplate(deps))
		api.GET("/threshold-templates/:id/rules", listTemplateRules(deps))
		api.POST("/threshold-templates/:id/rules", createTemplateRule(deps))

		// Thresholds (per-prefix overrides)
		api.GET("/thresholds", listThresholds(deps))
		api.POST("/thresholds", createThreshold(deps))
		api.GET("/thresholds/:id", getThreshold(deps))
		api.PUT("/thresholds/:id", updateThreshold(deps))
		api.DELETE("/thresholds/:id", deleteThreshold(deps))
		// Also used for template rule edit/delete
		api.PUT("/threshold-rules/:id", updateThreshold(deps))
		api.DELETE("/threshold-rules/:id", deleteThreshold(deps))

		// Responses
		api.GET("/responses", listResponses(deps))
		api.POST("/responses", createResponse(deps))
		api.GET("/responses/:id", getResponse(deps))
		api.PUT("/responses/:id", updateResponse(deps))
		api.DELETE("/responses/:id", deleteResponse(deps))

		// Response Actions
		api.GET("/responses/:id/actions", listActions(deps))
		api.POST("/responses/:id/actions", createAction(deps))
		api.PUT("/actions/:id", updateAction(deps))
		api.DELETE("/actions/:id", deleteAction(deps))
		api.GET("/actions/:id/xdrop-targets", getXDropTargets(deps))
		api.PUT("/actions/:id/xdrop-targets", setXDropTargets(deps))
		api.GET("/actions/:id/preconditions", listPreconditions(deps))
		api.PUT("/actions/:id/preconditions", replacePreconditions(deps))

		// Webhooks
		api.GET("/webhooks", listWebhooks(deps))
		api.POST("/webhooks", retiredLegacyWebhookWrite(deps))
		api.PUT("/webhooks/:id", retiredLegacyWebhookWrite(deps))
		api.DELETE("/webhooks/:id", retiredLegacyWebhookWrite(deps))

		// Stats summary (lightweight, for Dashboard)
		api.GET("/stats/summary", statsSummary(deps))

		// Baseline recommendations
		api.GET("/baseline", listBaselines(deps))

		// Time-series data for charts
		api.GET("/stats/timeseries", queryTimeseries(deps))

		// Traffic overview (real-time from ring buffer + total timeseries)
		api.GET("/stats/overview", trafficOverview(deps))
		api.GET("/stats/total-timeseries", totalTimeseries(deps))

		// Attacks
		api.GET("/attacks", listAttacks(deps))
		api.GET("/attacks/active", listActiveAttacks(deps))
		api.GET("/attacks/mitigation-brief", getMitigationBrief(deps))
		api.GET("/attacks/:id", getAttack(deps))
		api.GET("/attacks/:id/action-log", getAttackActionLog(deps))
		api.GET("/attacks/:id/sensor-logs", getAttackSensorLogs(deps))
		api.GET("/attacks/:id/mitigation-summary", getMitigationSummary(deps))
		api.POST("/attacks/:id/expire", expireAttack(deps))

		// Active response actions (BGP routing + xDrop filtering view)
		api.GET("/active-actions/bgp", listActiveBGPRoutes(deps))
		api.GET("/active-actions/xdrop", listActiveXDropRules(deps))
		api.GET("/active-actions/xdrop/delivery", queryXDropDelivery(deps))
		api.GET("/active-actions/timeline", getArtifactTimeline(deps))
		api.POST("/active-actions/force-remove", forceRemoveAction(deps))
		// v1.2 PR-5: operator endpoints for BGP orphan announcements.
		// Orphans have no attack_id/action_id, so force-remove's binding:"required"
		// on those fields would reject the request. These are dedicated endpoints
		// keyed on announcement_id.
		api.POST("/active-actions/bgp/orphan-force-withdraw", orphanForceWithdraw(deps))
		api.POST("/active-actions/bgp/orphan-dismiss", orphanDismiss(deps))
		api.GET("/active-actions/bgp/dismissed-orphans", listDismissedOrphans(deps))
		api.POST("/active-actions/bgp/orphan-undismiss", orphanUndismiss(deps))

		// Audit log
		api.GET("/audit-log", listAuditLog(deps))

		// Dynamic detection
		api.GET("/dynamic-detection/config", getDynDetectConfig(deps))
		api.PUT("/dynamic-detection/config", updateDynDetectConfig(deps))
		api.GET("/dynamic-detection/status", getDynDetectStatus(deps))

		// Settings — Response System v2 Connectors
		settings := api.Group("/settings")
		{
			// Webhook Connectors
			settings.GET("/webhook-connectors", listWebhookConnectors(deps))
			settings.POST("/webhook-connectors", createWebhookConnector(deps))
			settings.GET("/webhook-connectors/:id", getWebhookConnector(deps))
			settings.PUT("/webhook-connectors/:id", updateWebhookConnector(deps))
			settings.DELETE("/webhook-connectors/:id", deleteWebhookConnector(deps))
			settings.POST("/webhook-connectors/:id/test", testWebhookConnector(deps))

			// xDrop Connectors
			settings.GET("/xdrop-connectors", listXDropConnectors(deps))
			settings.POST("/xdrop-connectors", createXDropConnector(deps))
			settings.GET("/xdrop-connectors/:id", getXDropConnector(deps))
			settings.PUT("/xdrop-connectors/:id", updateXDropConnector(deps))
			settings.DELETE("/xdrop-connectors/:id", deleteXDropConnector(deps))
			settings.POST("/xdrop-connectors/:id/test", testXDropConnector(deps))

			// Shell Connectors
			settings.GET("/shell-connectors", listShellConnectors(deps))
			settings.POST("/shell-connectors", createShellConnector(deps))
			settings.GET("/shell-connectors/:id", getShellConnector(deps))
			settings.PUT("/shell-connectors/:id", updateShellConnector(deps))
			settings.DELETE("/shell-connectors/:id", deleteShellConnector(deps))

			// BGP Connectors (v3.1)
			settings.GET("/bgp-connectors", listBGPConnectors(deps))
			settings.POST("/bgp-connectors", createBGPConnector(deps))
			settings.GET("/bgp-connectors/:id", getBGPConnector(deps))
			settings.PUT("/bgp-connectors/:id", updateBGPConnector(deps))
			settings.DELETE("/bgp-connectors/:id", deleteBGPConnector(deps))
			settings.POST("/bgp-connectors/:id/test", testBGPConnector(deps))
			settings.GET("/bgp-connectors/:id/routes", listBGPRoutes(deps))
		}

		// v3.0: Flow Listeners + Sources
		api.GET("/flow-listeners", listFlowListeners(deps))
		api.POST("/flow-listeners", createFlowListener(deps))
		api.GET("/flow-listeners/:id", getFlowListener(deps))
		api.PUT("/flow-listeners/:id", updateFlowListener(deps))
		api.DELETE("/flow-listeners/:id", deleteFlowListener(deps))

		api.GET("/flow-sources", listFlowSources(deps))
		api.POST("/flow-sources", createFlowSource(deps))
		api.GET("/flow-sources/:id", getFlowSource(deps))
		api.PUT("/flow-sources/:id", updateFlowSource(deps))
		api.DELETE("/flow-sources/:id", deleteFlowSource(deps))
	}

	// SPA fallback: non-/api/ paths serve frontend (Phase 8)
	r.NoRoute(func(c *gin.Context) {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
	})

	return r
}

func limitBody(n int64) gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.ContentLength > n {
			errResponse(c, http.StatusRequestEntityTooLarge, "request body too large")
			c.Abort()
			return
		}
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, n)
		if c.Request.ContentLength < 0 {
			// A JSON decoder can stop before the last chunk, even on a valid request.
			body, err := io.ReadAll(c.Request.Body)
			if err != nil {
				var tooLarge *http.MaxBytesError
				if errors.As(err, &tooLarge) {
					errResponse(c, http.StatusRequestEntityTooLarge, "request body too large")
				} else {
					errResponse(c, http.StatusBadRequest, err.Error())
				}
				c.Abort()
				return
			}
			c.Request.Body = io.NopCloser(bytes.NewReader(body))
		}
	}
}

func securityHeaders(c *gin.Context) {
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("X-Frame-Options", "DENY")
	c.Header("Referrer-Policy", "same-origin")
	c.Header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
	c.Next()
}

// JSON response helpers
func ok(c *gin.Context, data any) {
	c.JSON(http.StatusOK, data)
}

func created(c *gin.Context, data any) {
	c.JSON(http.StatusCreated, data)
}

func errResponse(c *gin.Context, code int, msg string) {
	c.JSON(code, gin.H{"error": msg})
}

// storeFailure maps known input errors and keeps all other database details in logs.
func storeFailure(c *gin.Context, prefix string, err error) (int, string) {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505":
			return http.StatusConflict, prefix + "already exists"
		case "23503":
			if c.Request.Method == http.MethodDelete {
				return http.StatusConflict, prefix + "in use"
			}
			return http.StatusBadRequest, prefix + "referenced object not found"
		case "23514", "23502":
			return http.StatusBadRequest, prefix + "invalid value"
		case "22P02", "2201X":
			return http.StatusBadRequest, prefix + "invalid input"
		}
	}
	return http.StatusInternalServerError, storeInternal(c, prefix, err)
}

// storeInternal preserves diagnostic details in the log, with a fixed HTTP message.
func storeInternal(c *gin.Context, prefix string, err error) string {
	if !errors.Is(err, context.Canceled) || c.Request.Context().Err() != context.Canceled {
		log.Printf("ERROR api: %s %s: %s%v", c.Request.Method, c.FullPath(), prefix, err)
	}
	return prefix + "database error"
}

func dbError(c *gin.Context, prefix string, err error) {
	status, msg := storeFailure(c, prefix, err)
	errResponse(c, status, msg)
}
