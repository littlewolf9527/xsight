package action

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/littlewolf9527/xsight/controller/internal/store"
)

// SetXDropAuth applies the v3 machine credential shared by action and API callers.
func SetXDropAuth(req *http.Request, apiKey string) {
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
}

// XDropHTTPError preserves the v3 code and field in user-visible failures.
func XDropHTTPError(status int, body []byte, key string) string {
	// Mask keys before truncation. Matching URLs before decoding can consume a JSON escape.
	text := redactXDropKey(string(body), key)
	var detail struct{ Code, Field, Message string }
	var message string
	if status >= 400 && json.Unmarshal([]byte(text), &detail) == nil && detail.Code != "" {
		field := ""
		if detail.Field != "" {
			field = " field=" + detail.Field
		}
		message = fmt.Sprintf("HTTP %d %s%s: %s", status, detail.Code, field, detail.Message)
	} else {
		message = fmt.Sprintf("HTTP %d: %s", status, truncateStr(text, 1024))
	}
	return redactXDropError(message, key)
}

func RedactXDropError(detail, key string) string {
	return redactXDropError(detail, key)
}

func XDropGetError(err error, key string) string {
	var u *url.Error
	for errors.As(err, &u) && u.Err != nil {
		err = u.Err
	}
	return redactXDropError(err.Error(), key)
}

type XDropDelivery struct {
	RuleID    string `json:"rule_id"`
	TargetGen uint64 `json:"target_gen"`
	Epoch     string `json:"epoch"`
	Nodes     []struct {
		Name  string `json:"name"`
		State string `json:"state"`
		Code  string `json:"code,omitempty"`
		Error string `json:"error,omitempty"`
	} `json:"nodes"`
}

// QueryXDropDelivery returns nil for an absent rule and retries one stale epoch.
func QueryXDropDelivery(ctx context.Context, conn store.XDropConnector, ruleID string) (_ *XDropDelivery, err error) {
	defer func() {
		if err != nil {
			err = errors.New(XDropGetError(err, conn.APIKey))
		}
	}()
	timeout := 10 * time.Second
	if conn.TimeoutMs > 0 {
		timeout = time.Duration(conn.TimeoutMs) * time.Millisecond
	}
	client := &http.Client{Timeout: timeout, Transport: NoRedirectTransport{Base: http.DefaultTransport}}
	get := func(path string) ([]byte, int, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(conn.APIURL, "/")+path, nil)
		if err != nil {
			return nil, 0, err
		}
		SetXDropAuth(req, conn.APIKey)
		resp, err := client.Do(req)
		if err != nil {
			return nil, 0, err
		}
		defer resp.Body.Close()
		if message := RedirectMessage(resp.StatusCode); message != "" {
			return nil, resp.StatusCode, fmt.Errorf("%s", message)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		return body, resp.StatusCode, err
	}
	for attempt := 0; attempt < 2; attempt++ {
		body, status, err := get("/nodes")
		if err != nil {
			return nil, err
		}
		if status != http.StatusOK {
			return nil, errors.New(XDropHTTPError(status, body, conn.APIKey))
		}
		var nodes struct{ Epoch string }
		if err := json.Unmarshal(body, &nodes); err != nil {
			return nil, err
		}
		if nodes.Epoch == "" {
			return nil, fmt.Errorf("v3 nodes epoch missing")
		}
		body, status, err = get("/rules/" + url.PathEscape(ruleID) + "/delivery?gen=0&epoch=" + url.QueryEscape(nodes.Epoch))
		if err != nil {
			return nil, err
		}
		var detail struct{ Code string }
		_ = json.Unmarshal(body, &detail)
		if status == http.StatusConflict && detail.Code == "gen_epoch_mismatch" && attempt == 0 {
			continue
		}
		if status == http.StatusNotFound {
			return nil, nil
		}
		if status != http.StatusOK {
			return nil, errors.New(XDropHTTPError(status, body, conn.APIKey))
		}
		var delivery XDropDelivery
		if err := json.Unmarshal(body, &delivery); err != nil {
			return nil, err
		}
		for i := range delivery.Nodes {
			delivery.Nodes[i].Code = redactXDropError(delivery.Nodes[i].Code, conn.APIKey)
			delivery.Nodes[i].Error = redactXDropError(delivery.Nodes[i].Error, conn.APIKey)
		}
		return &delivery, nil
	}
	return nil, fmt.Errorf("gen_epoch_mismatch")
}
