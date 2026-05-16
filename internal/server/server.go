package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	urlpkg "net/url"
	"strings"
	"text/template"
	"time"

	"github.com/alexbakker/alertmanager-ntfy/internal/alertmanager"
	"github.com/alexbakker/alertmanager-ntfy/internal/config"
	ginzap "github.com/gin-contrib/zap"
	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

const (
	keyRequestID = "request_id"
)

type Server struct {
	e      *gin.Engine
	cfg    *config.Config
	logger *zap.Logger
	http   *http.Client
}

type ntfyAction struct {
	Action string `json:"action"`
	Label  string `json:"label"`
	URL    string `json:"url"`
}

func New(logger *zap.Logger, cfg *config.Config) *Server {
	gin.SetMode(gin.ReleaseMode)
	e := gin.New()
	e.Use(func(c *gin.Context) {
		// If there's no X-Request-Id in the headers, we generate one ourselves
		// so that we can correlate log lines to a single request
		var requestID string
		if requestID = c.Writer.Header().Get("X-Request-Id"); requestID == "" {
			requestID = generateRequestID()
		}

		c.Set(keyRequestID, requestID)
		c.Next()
	})
	e.Use(ginzap.GinzapWithConfig(logger, &ginzap.Config{
		Context: ginzap.Fn(func(c *gin.Context) []zapcore.Field {
			requestID, ok := c.Get("request_id")
			if !ok {
				panic("request_id is not set in gin context")
			}
			return []zapcore.Field{zap.String(keyRequestID, requestID.(string))}
		}),
		SkipPaths: []string{"/health"},
	}))
	e.Use(ginzap.RecoveryWithZap(logger, true))

	s := Server{
		e:      e,
		cfg:    cfg,
		logger: logger,
		http:   &http.Client{Timeout: cfg.Ntfy.Timeout},
	}

	if cfg.HTTP.Auth.Valid() {
		s.e.POST("/hook", gin.BasicAuth(gin.Accounts{cfg.HTTP.Auth.Username: cfg.HTTP.Auth.Password}), s.handleWebhook)
	} else {
		logger.Warn("Basic auth is disabled")
		s.e.POST("/hook", s.handleWebhook)
	}

	s.e.GET("/health", s.handleHealthCheck)
	return &s
}

func (s *Server) handleHealthCheck(c *gin.Context) {
	logger := s.logger
	if requestID, ok := c.Get(keyRequestID); ok {
		logger = logger.With(zap.String(keyRequestID, requestID.(string)))
	}
	logger.Debug("Handling healthcheck")
	c.JSON(200, gin.H{
		"status": "OK",
	})
}

func (s *Server) handleWebhook(c *gin.Context) {
	logger := s.logger
	if requestID, ok := c.Get(keyRequestID); ok {
		logger = logger.With(zap.String(keyRequestID, requestID.(string)))
	}
	logger.Info("Handling webhook")

	body, err := c.GetRawData()
	if err != nil {
		logger.Error("Failed to get raw request body", zap.Error(err))
		c.Status(http.StatusBadRequest)
		return
	}
	logger.Debug("Received webhook request", zap.String("body", string(body)))
	c.Request.Body = io.NopCloser(bytes.NewBuffer(body))

	var payload alertmanager.Payload
	if err := json.NewDecoder(c.Request.Body).Decode(&payload); err != nil {
		logger.Error("Failed to unmarshal webhook payload", zap.Error(err))
		c.Status(http.StatusBadRequest)
		return
	}

	if len(payload.Alerts) == 0 {
		logger.Warn("Received an empty list of alerts")
		c.Status(http.StatusOK)
		return
	}

	if !s.cfg.Ntfy.Async {
		if s.forwardAlerts(logger, &payload) {
			c.Status(http.StatusOK)
		} else {
			c.Status(http.StatusBadGateway)
		}
		return
	}

	go s.forwardAlerts(logger, &payload)
	c.Status(http.StatusAccepted)
}

func (s *Server) forwardAlerts(logger *zap.Logger, payload *alertmanager.Payload) bool {
	success := true
	for _, alert := range payload.Alerts {
		logger := logger.With(zap.String("alert_fingerprint", alert.Fingerprint))
		if err := s.forwardAlert(logger, payload, alert); err != nil {
			logger.Error("Failed to forward alert to ntfy", zap.Error(err))
			success = false
		} else {
			logger.Info("Successfully forwarded alert to ntfy")
		}
	}
	return success
}

func (s *Server) forwardAlert(logger *zap.Logger, payload *alertmanager.Payload, alert *alertmanager.Alert) error {
	isResolved := alert.Status == "resolved"
	isDelete := isResolved && s.cfg.Ntfy.DeleteResolvedNotification

	// If delete is enabled, we skip the update and just delete
	if isDelete {
		return s.deleteNotification(logger, alert, payload)
	}

	// Always update the notification first
	if err := s.updateNotification(logger, payload, alert); err != nil {
		return fmt.Errorf("update notification: %w", err)
	}

	// If clear is enabled, clear after a delay (non-blocking)
	if isResolved && s.cfg.Ntfy.ClearResolvedNotification {
		go func() {
			time.Sleep(s.cfg.Ntfy.ClearDelay)
			if err := s.clearNotification(logger, alert, payload); err != nil {
				logger.Error("Failed to clear notification", zap.Error(err))
			}
		}()
	}

	return nil
}

func (s *Server) updateNotification(logger *zap.Logger, payload *alertmanager.Payload, alert *alertmanager.Alert) error {
	tmplCtx := templateContext{Alert: alert, Payload: payload}

	var titleBuf bytes.Buffer
	if err := (*template.Template)(s.cfg.Ntfy.Notification.Templates.Title).Execute(&titleBuf, &tmplCtx); err != nil {
		return fmt.Errorf("render title template: %w", err)
	}
	title := strings.TrimSpace(titleBuf.String())

	var descBuf bytes.Buffer
	if err := (*template.Template)(s.cfg.Ntfy.Notification.Templates.Description).Execute(&descBuf, &tmplCtx); err != nil {
		return fmt.Errorf("render description template: %w", err)
	}
	description := strings.TrimSpace(descBuf.String())

	// If the description is empty, send the title as the description so that
	// the ntfy app doesn't fall back to setting "triggered" as the description.
	if description == "" {
		description = title
		title = ""
	}

	url, err := s.getUrl(alert, payload)
	if err != nil {
		return err
	}

	req, err := http.NewRequest("POST", url.String(), strings.NewReader(description))
	if err != nil {
		return fmt.Errorf("http request: %w", err)
	}

	if s.cfg.Ntfy.Auth != nil {
		if s.cfg.Ntfy.Auth.BasicAuth.Valid() {
			req.SetBasicAuth(s.cfg.Ntfy.Auth.BasicAuth.Username, s.cfg.Ntfy.Auth.BasicAuth.Password)
		} else if s.cfg.Ntfy.Auth.Token != nil && *s.cfg.Ntfy.Auth.Token != "" {
			req.Header.Add("Authorization", "Bearer "+*s.cfg.Ntfy.Auth.Token)
		}
	}

	var tags []string
	for _, tag := range s.cfg.Ntfy.Notification.Tags {
		if tag.Condition != nil {
			match, err := tag.Condition.Evaluable.EvalBool(context.Background(), exprMap(alert, payload))
			if err != nil {
				// Expression evaluation errors should not prevent the notification from being sent
				logger.Warn(
					"Tag condition expression evaluation failed",
					zap.String("expression", tag.Condition.Text),
					zap.Error(err),
				)
				continue
			}

			if !match {
				continue
			}
		}

		tags = append(tags, tag.Tag)
	}
	tags = append(tags, convertLabelsToTags(alert.Labels)...)

	if title != "" {
		req.Header.Set("X-Title", title)
	}
	if len(tags) > 0 {
		req.Header.Set("X-Tags", strings.Join(tags, tagSeparator))
	}

	if len(s.cfg.Ntfy.Notification.Templates.Actions) > 0 {
		var validActions []ntfyAction
		for _, actionConfig := range s.cfg.Ntfy.Notification.Templates.Actions {
			if actionConfig.Condition != nil {
				match, err := actionConfig.Condition.Evaluable.EvalBool(context.Background(), exprMap(alert, payload))
				if err != nil {
					logger.Warn("Action condition expression evaluation failed, skipping action",
						zap.String("action", actionConfig.Label),
						zap.String("expression", actionConfig.Condition.Text),
						zap.Error(err))
					continue
				}
				if !match {
					continue
				}
			}

			urlTmpl, err := template.New("url").Option("missingkey=zero").Parse(actionConfig.URL)
			if err != nil {
				logger.Warn("Invalid action URL template, skipping action",
					zap.String("action", actionConfig.Label),
					zap.Error(err))
				continue
			}

			var urlBuf bytes.Buffer
			if err := urlTmpl.Execute(&urlBuf, &tmplCtx); err != nil {
				logger.Warn("Failed to render action URL template, skipping action",
					zap.String("action", actionConfig.Label),
					zap.Error(err))
				continue
			}

			validActions = append(validActions, ntfyAction{
				Action: actionConfig.Action,
				Label:  actionConfig.Label,
				URL:    strings.TrimSpace(urlBuf.String()),
			})
		}

		if len(validActions) > 0 {
			jsonActions, err := json.Marshal(validActions)
			if err != nil {
				logger.Warn("Failed to marshal actions, sending notification without actions", zap.Error(err))
			} else {
				req.Header.Set("X-Actions", string(jsonActions))
			}
		}
	}

	if s.cfg.Ntfy.Notification.Priority != nil {
		priority, err := evalStringExpr(s.cfg.Ntfy.Notification.Priority, alert, payload)
		if err != nil {
			// Expression evaluation errors should not prevent the notification from being sent
			logger.Warn(
				"Priority expression evaluation failed",
				zap.String("expression", s.cfg.Ntfy.Notification.Priority.Expression.Text),
				zap.Error(err),
			)
		}

		if priority != "" {
			req.Header.Set("X-Priority", priority)
		}
	}
	for headerName, headerTemplate := range s.cfg.Ntfy.Notification.Templates.Headers {
		var headerBuf bytes.Buffer
		if err := (*template.Template)(headerTemplate).Execute(&headerBuf, &tmplCtx); err != nil {
			return fmt.Errorf("render header %s template: %w", headerName, err)
		}
		headerValue := strings.ReplaceAll(strings.TrimSpace(headerBuf.String()), "\n", "")

		req.Header.Set(headerName, headerValue)
	}

	return s.sendNtfyRequest(logger, req, description)
}

func (s *Server) clearNotification(logger *zap.Logger, alert *alertmanager.Alert, payload *alertmanager.Payload) error {
	logger.Debug("Alert is resolved, clearing notification")

	url, err := s.getUrl(alert, payload)
	if err != nil {
		return err
	}
	url.Path += "/clear"

	req, err := http.NewRequest("PUT", url.String(), nil)
	if err != nil {
		return fmt.Errorf("clear http request: %w", err)
	}

	s.setAuthHeader(req)
	return s.sendNtfyRequest(logger, req, "")
}

func (s *Server) deleteNotification(logger *zap.Logger, alert *alertmanager.Alert, payload *alertmanager.Payload) error {
	logger.Debug("Alert is resolved, deleting notification")

	url, err := s.getUrl(alert, payload)
	if err != nil {
		return err
	}

	req, err := http.NewRequest("DELETE", url.String(), nil)
	if err != nil {
		return fmt.Errorf("delete http request: %w", err)
	}

	s.setAuthHeader(req)
	return s.sendNtfyRequest(logger, req, "")
}

func (s *Server) setAuthHeader(req *http.Request) {
	if s.cfg.Ntfy.Auth == nil {
		return
	}
	if s.cfg.Ntfy.Auth.BasicAuth.Valid() {
		req.SetBasicAuth(s.cfg.Ntfy.Auth.BasicAuth.Username, s.cfg.Ntfy.Auth.BasicAuth.Password)
	} else if s.cfg.Ntfy.Auth.Token != nil && *s.cfg.Ntfy.Auth.Token != "" {
		req.Header.Add("Authorization", "Bearer "+*s.cfg.Ntfy.Auth.Token)
	}
}

func (s *Server) sendNtfyRequest(logger *zap.Logger, req *http.Request, description string) error {
	headers := req.Header.Clone()
	if headers.Get("Authorization") != "" {
		headers.Set("Authorization", "<redacted>")
	}

	logFields := []zap.Field{
		zap.String("method", req.Method),
		zap.String("url", req.URL.String()),
		zap.Any("headers", headers),
	}
	if req.Method == "POST" {
		logFields = append(logFields, zap.String("body", description))
	}
	logger.Debug("Sending alert to ntfy", logFields...)

	res, err := s.http.Do(req)
	if err != nil {
		return fmt.Errorf("http request: %w", err)
	}
	defer res.Body.Close()

	bodyBytes, _ := io.ReadAll(res.Body)
	logger.Debug("Received response from ntfy",
		zap.Int("status_code", res.StatusCode),
		zap.String("body", string(bodyBytes)),
	)

	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("http %d, %s", res.StatusCode, http.StatusText(res.StatusCode))
	}

	return nil
}

func (s *Server) Run(addr string) error {
	return s.e.Run(addr)
}

func (s *Server) getUrl(alert *alertmanager.Alert, payload *alertmanager.Payload) (*urlpkg.URL, error) {
	url, err := urlpkg.Parse(s.cfg.Ntfy.BaseURL)
	if err != nil {
		return nil, err
	}

	topic, err := evalStringExpr(&s.cfg.Ntfy.Notification.Topic, alert, payload)
	if err != nil {
		return nil, fmt.Errorf("topic expression eval: %w", err)
	}

	if topic == "" {
		return nil, errors.New("topic is empty")
	}

	if s.cfg.Ntfy.UpdateExistingNotification {
		url.Path, err = urlpkg.JoinPath(url.Path, topic, alert.Fingerprint)
	} else {
		url.Path, err = urlpkg.JoinPath(url.Path, topic)
	}
	if err != nil {
		return nil, fmt.Errorf("url path join: %w", err)
	}

	return url, nil
}

func evalStringExpr(expr *config.StringExpression, alert *alertmanager.Alert, payload *alertmanager.Payload) (string, error) {
	if expr.Expression != nil {
		return expr.Expression.Evaluable.EvalString(context.Background(), exprMap(alert, payload))
	}

	return expr.Text, nil
}
