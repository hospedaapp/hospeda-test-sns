package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSNSSuiteEndToEndWithMocks(t *testing.T) {
	var appSrv *httptest.Server
	token := "snstok_valid_123"
	secret := "snssec_signing_456"

	mockGW := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, `{"error":"invalid token"}`, http.StatusUnauthorized)
			return
		}
		var body struct {
			Event      string            `json:"event"`
			Subject    string            `json:"subject"`
			Message    string            `json:"message"`
			Attributes map[string]string `json:"attributes"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		msgID := "snsmsg_mock01"
		if body.Event == "pedido.pago" {
			go func() {
				ts := strconv.FormatInt(time.Now().Unix(), 10)
				env, _ := json.Marshal(map[string]any{
					"id":         msgID,
					"event":      body.Event,
					"subject":    body.Subject,
					"message":    body.Message,
					"attributes": body.Attributes,
				})
				mac := hmac.New(sha256.New, []byte(secret))
				mac.Write([]byte(ts + "."))
				mac.Write(env)
				req, _ := http.NewRequest(http.MethodPost, appSrv.URL+"/webhook/sns", strings.NewReader(string(env)))
				req.Header.Set("X-Hospeda-SNS-Topic", "pedidos")
				req.Header.Set("X-Hospeda-SNS-Event", body.Event)
				req.Header.Set("X-Hospeda-SNS-Message-Id", msgID)
				req.Header.Set("X-Hospeda-SNS-Timestamp", ts)
				req.Header.Set("X-Hospeda-SNS-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
				_, _ = http.DefaultClient.Do(req)
			}()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true,
			"message": map[string]any{
				"id":                msgID,
				"event":             body.Event,
				"jetStreamMirrored": true,
				"deliveries":        []map[string]any{{"subscriptionName": "wh-test", "status": "delivered"}},
			},
		})
	}))
	defer mockGW.Close()

	mockPublic := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"error":"blocked external"}`, http.StatusForbidden)
	}))
	defer mockPublic.Close()

	app := &App{
		internalURL:    mockGW.URL,
		topicID:        "snstop_1",
		publishToken:   token,
		signingSecret:  secret,
		testEvent:      "pedido.pago",
		expectWebhook:  true,
		publicPanelURL: mockPublic.URL,
		httpClient:     http.DefaultClient,
		waiters:        make(map[string]chan ReceivedSNS),
	}
	appSrv = httptest.NewServer(app.routes())
	defer appSrv.Close()

	resp, err := http.Get(appSrv.URL + "/test?format=json")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 PASS, got %d", resp.StatusCode)
	}
	var report TestReport
	if err := json.NewDecoder(resp.Body).Decode(&report); err != nil {
		t.Fatal(err)
	}
	if report.Status != "PASS" || report.Failed != 0 || report.Passed != 6 {
		t.Fatalf("expected 6 passed tests, got %+v", report)
	}
}

func TestAccessKeyProtection(t *testing.T) {
	app := &App{testAccessKey: "chave-secreta-123"}
	h := app.routes()

	reqDenied := httptest.NewRequest(http.MethodGet, "/test?format=json", nil)
	recDenied := httptest.NewRecorder()
	h.ServeHTTP(recDenied, reqDenied)
	if recDenied.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when key is missing, got %d", recDenied.Code)
	}

	reqWrong := httptest.NewRequest(http.MethodGet, "/test?key=errada", nil)
	recWrong := httptest.NewRecorder()
	h.ServeHTTP(recWrong, reqWrong)
	if recWrong.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when key is wrong, got %d", recWrong.Code)
	}

	reqHeader := httptest.NewRequest(http.MethodGet, "/test?format=json", nil)
	reqHeader.Header.Set("X-Test-Key", "chave-secreta-123")
	recHeader := httptest.NewRecorder()
	h.ServeHTTP(recHeader, reqHeader)
	if recHeader.Code == http.StatusUnauthorized {
		t.Fatalf("expected request with valid X-Test-Key not to return 401")
	}
}
