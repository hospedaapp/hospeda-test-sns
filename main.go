package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

type TestResult struct {
	Name       string         `json:"name"`
	Status     string         `json:"status"`
	DurationMs int64          `json:"durationMs"`
	Summary    string         `json:"summary"`
	Created    map[string]any `json:"created,omitempty"`
	Error      string         `json:"error,omitempty"`
	Hint       string         `json:"hint,omitempty"`
}

type TestReport struct {
	Service    string         `json:"service"`
	RunID      string         `json:"runId"`
	Status     string         `json:"status"`
	Hostname   string         `json:"hostname"`
	ExecutedAt string         `json:"executedAt"`
	DurationMs int64          `json:"durationMs"`
	Passed     int            `json:"passed"`
	Failed     int            `json:"failed"`
	Skipped    int            `json:"skipped"`
	Config     map[string]any `json:"config"`
	Created    map[string]any `json:"created"`
	Tests      []TestResult   `json:"tests"`
}

type ReceivedSNS struct {
	ReceivedAt     time.Time         `json:"receivedAt"`
	Topic          string            `json:"topic"`
	Event          string            `json:"event"`
	MessageID      string            `json:"messageId"`
	Timestamp      string            `json:"timestamp"`
	Signature      string            `json:"signature,omitempty"`
	SignatureValid *bool             `json:"signatureValid,omitempty"`
	Headers        map[string]string `json:"headers"`
	Body           string            `json:"body"`
}

type App struct {
	internalURL    string
	topicID        string
	publishToken   string
	signingSecret  string
	testEvent      string
	expectWebhook  bool
	publicPanelURL string
	testAccessKey  string
	httpClient     *http.Client

	mu       sync.Mutex
	received []ReceivedSNS
	waiters  map[string]chan ReceivedSNS
}

func newAppFromEnv() *App {
	expectWH := strings.ToLower(envOr("SNS_EXPECT_WEBHOOK", "true")) != "false"
	return &App{
		internalURL:    strings.TrimRight(envOr("SNS_INTERNAL_URL", "http://sns-http:4223"), "/"),
		topicID:        strings.TrimSpace(os.Getenv("SNS_TOPIC_ID")),
		publishToken:   strings.TrimSpace(os.Getenv("SNS_PUBLISH_TOKEN")),
		signingSecret:  strings.TrimSpace(os.Getenv("SNS_SIGNING_SECRET")),
		testEvent:      envOr("SNS_TEST_EVENT", "pedido.pago"),
		expectWebhook:  expectWH,
		publicPanelURL: strings.TrimRight(envOr("PUBLIC_PANEL_URL", "https://host.hospeda.app"), "/"),
		testAccessKey:  strings.TrimSpace(os.Getenv("TEST_ACCESS_KEY")),
		httpClient:     &http.Client{Timeout: 12 * time.Second},
		waiters:        make(map[string]chan ReceivedSNS),
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func maskSecret(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "(não configurado)"
	}
	if len(s) <= 8 {
		return "********"
	}
	return s[:4] + "…" + s[len(s)-4:]
}

func verifySNSHMAC(secret, timestamp string, rawBody []byte, sigHeader string) bool {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(rawBody)
	expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(expected), []byte(strings.TrimSpace(sigHeader)))
}

func (a *App) registerWaiter(marker string) chan ReceivedSNS {
	ch := make(chan ReceivedSNS, 1)
	a.mu.Lock()
	a.waiters[marker] = ch
	a.mu.Unlock()
	return ch
}

func (a *App) unregisterWaiter(marker string) {
	a.mu.Lock()
	delete(a.waiters, marker)
	a.mu.Unlock()
}

func (a *App) handleSNSWebhook(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 512<<10))
	if err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	hdrs := map[string]string{}
	for _, k := range []string{
		"X-Hospeda-SNS-Topic",
		"X-Hospeda-SNS-Event",
		"X-Hospeda-SNS-Message-Id",
		"X-Hospeda-SNS-Subscription-Id",
		"X-Hospeda-SNS-Timestamp",
		"X-Hospeda-SNS-Signature",
		"Content-Type",
	} {
		if v := r.Header.Get(k); v != "" {
			hdrs[k] = v
		}
	}
	ts := r.Header.Get("X-Hospeda-SNS-Timestamp")
	sig := r.Header.Get("X-Hospeda-SNS-Signature")
	rec := ReceivedSNS{
		ReceivedAt: time.Now().UTC(),
		Topic:      r.Header.Get("X-Hospeda-SNS-Topic"),
		Event:      r.Header.Get("X-Hospeda-SNS-Event"),
		MessageID:  r.Header.Get("X-Hospeda-SNS-Message-Id"),
		Timestamp:  ts,
		Signature:  sig,
		Headers:    hdrs,
		Body:       string(raw),
	}
	if a.signingSecret != "" {
		ok := verifySNSHMAC(a.signingSecret, ts, raw, sig)
		rec.SignatureValid = &ok
	}

	a.mu.Lock()
	a.received = append([]ReceivedSNS{rec}, a.received...)
	if len(a.received) > 25 {
		a.received = a.received[:25]
	}
	for marker, ch := range a.waiters {
		if strings.Contains(rec.Body, marker) || (rec.MessageID != "" && rec.MessageID == marker) {
			select {
			case ch <- rec:
			default:
			}
		}
	}
	a.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "messageId": rec.MessageID})
}

func (a *App) runSuite(ctx context.Context) TestReport {
	started := time.Now()
	runID := "snstest-" + randomHex(4)
	hostname, _ := os.Hostname()
	brt := time.FixedZone("BRT", -3*3600)

	report := TestReport{
		Service:    "SNS · Notificações Fan-out sobre NATS + JetStream (Hospeda App)",
		RunID:      runID,
		Hostname:   hostname,
		ExecutedAt: started.In(brt).Format("02/01/2006 15:04:05 BRT"),
		Config: map[string]any{
			"SNS_INTERNAL_URL":   a.internalURL,
			"SNS_TOPIC_ID":       a.topicID,
			"SNS_PUBLISH_TOKEN":  maskSecret(a.publishToken),
			"SNS_SIGNING_SECRET": maskSecret(a.signingSecret),
			"SNS_TEST_EVENT":     a.testEvent,
			"SNS_EXPECT_WEBHOOK": a.expectWebhook,
			"PUBLIC_PANEL_URL":   a.publicPanelURL,
		},
		Created: map[string]any{},
		Tests:   []TestResult{},
	}

	add := func(res TestResult) {
		switch res.Status {
		case "PASS":
			report.Passed++
		case "FAIL":
			report.Failed++
		default:
			report.Skipped++
		}
		report.Tests = append(report.Tests, res)
	}

	// 1. Configuração & Conectividade TCP no Gateway Interno (sns-http:4223)
	t1 := time.Now()
	if a.topicID == "" || a.publishToken == "" {
		add(TestResult{
			Name:       "1. Configuração de Variáveis & Gateway Interno (sns-http:4223)",
			Status:     "FAIL",
			DurationMs: time.Since(t1).Milliseconds(),
			Error:      "Configure SNS_TOPIC_ID e SNS_PUBLISH_TOKEN nas variáveis de ambiente (.env) do container.",
			Hint:       "Crie um tópico em Serviços → SNS e copie o ID, o Publish Token e o Signing Secret HMAC para este container.",
		})
		report.Status = "FAIL"
		report.DurationMs = time.Since(started).Milliseconds()
		return report
	}
	parsedGW, parseErr := url.Parse(a.internalURL)
	if parseErr != nil || parsedGW.Host == "" {
		add(TestResult{
			Name:       "1. DNS & Conectividade TCP no Gateway Interno (sns-http:4223)",
			Status:     "FAIL",
			DurationMs: time.Since(t1).Milliseconds(),
			Error:      fmt.Sprintf("SNS_INTERNAL_URL inválida: %q", a.internalURL),
		})
		report.Status = "FAIL"
		report.DurationMs = time.Since(started).Milliseconds()
		return report
	}
	host := parsedGW.Hostname()
	port := parsedGW.Port()
	if port == "" {
		port = "4223"
	}
	ips, _ := net.DefaultResolver.LookupHost(ctx, host)
	conn, dialErr := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if dialErr != nil {
		add(TestResult{
			Name:       "1. DNS & Conectividade TCP no Gateway Interno (" + parsedGW.Host + ")",
			Status:     "FAIL",
			DurationMs: time.Since(t1).Milliseconds(),
			Created:    map[string]any{"host": host, "port": port, "ips": ips},
			Error:      fmt.Sprintf("Falha ao conectar no gateway interno %s: %v", net.JoinHostPort(host, port), dialErr),
			Hint:       "Confirme que o container está rodando na plataforma Hospeda App com o serviço SNS ativo e recrie-o se necessário.",
		})
		report.Status = "FAIL"
		report.DurationMs = time.Since(started).Milliseconds()
		return report
	}
	_ = conn.Close()
	pubEndpoint := a.internalURL + "/hooks/sns/topics/" + url.PathEscape(a.topicID) + "/publish"
	report.Created["internalPublishUrl"] = pubEndpoint
	add(TestResult{
		Name:       "1. DNS & Conectividade TCP no Gateway Interno (" + parsedGW.Host + ")",
		Status:     "PASS",
		DurationMs: time.Since(t1).Milliseconds(),
		Summary:    fmt.Sprintf("Gateway interno %s acessível via TCP.", net.JoinHostPort(host, port)),
		Created:    map[string]any{"endpoint": pubEndpoint, "resolvedIPs": ips},
	})

	// 2. Segurança: Bloqueio de Acesso Externo (403 Forbidden)
	t2 := time.Now()
	if a.publicPanelURL != "" {
		extURL := a.publicPanelURL + "/hooks/sns/topics/" + url.PathEscape(a.topicID) + "/publish"
		reqExt, _ := http.NewRequestWithContext(ctx, http.MethodPost, extURL, strings.NewReader(`{"event":"ping","message":"external"}`))
		reqExt.Header.Set("Authorization", "Bearer "+a.publishToken)
		reqExt.Header.Set("Content-Type", "application/json")
		respExt, errExt := a.httpClient.Do(reqExt)
		if errExt != nil {
			add(TestResult{
				Name:       "2. Segurança — Bloqueio de Acesso Externo (403 Forbidden)",
				Status:     "SKIP",
				DurationMs: time.Since(t2).Milliseconds(),
				Summary:    fmt.Sprintf("Não foi possível consultar %s (%v).", extURL, errExt),
			})
		} else {
			rawExt, _ := io.ReadAll(io.LimitReader(respExt.Body, 512))
			_ = respExt.Body.Close()
			if respExt.StatusCode == http.StatusForbidden {
				add(TestResult{
					Name:       "2. Segurança — Bloqueio de Acesso Externo (403 Forbidden)",
					Status:     "PASS",
					DurationMs: time.Since(t2).Milliseconds(),
					Summary:    "Acesso externo em /hooks/sns/* bloqueado com HTTP 403.",
					Created:    map[string]any{"testedUrl": extURL, "httpStatus": respExt.StatusCode, "response": strings.TrimSpace(string(rawExt))},
				})
			} else {
				add(TestResult{
					Name:       "2. Segurança — Bloqueio de Acesso Externo (403 Forbidden)",
					Status:     "FAIL",
					DurationMs: time.Since(t2).Milliseconds(),
					Error:      fmt.Sprintf("Esperado HTTP 403 no acesso externo, recebido HTTP %d: %s", respExt.StatusCode, strings.TrimSpace(string(rawExt))),
				})
			}
		}
	}

	// 3. Autenticação: Token Inválido Rejeitado (401)
	t3 := time.Now()
	reqBad, _ := http.NewRequestWithContext(ctx, http.MethodPost, pubEndpoint, strings.NewReader(`{"event":"ping","message":"bad-token"}`))
	reqBad.Header.Set("Authorization", "Bearer snstok_invalido_teste")
	reqBad.Header.Set("Content-Type", "application/json")
	respBad, errBad := a.httpClient.Do(reqBad)
	if errBad != nil {
		add(TestResult{
			Name:       "3. Autenticação — Rejeição de Token Inválido",
			Status:     "FAIL",
			DurationMs: time.Since(t3).Milliseconds(),
			Error:      fmt.Sprintf("Erro de rede ao testar token inválido: %v", errBad),
		})
	} else {
		rawBad, _ := io.ReadAll(io.LimitReader(respBad.Body, 512))
		_ = respBad.Body.Close()
		if respBad.StatusCode == http.StatusUnauthorized || respBad.StatusCode == http.StatusForbidden {
			add(TestResult{
				Name:       "3. Autenticação — Rejeição de Token Inválido",
				Status:     "PASS",
				DurationMs: time.Since(t3).Milliseconds(),
				Summary:    fmt.Sprintf("Token inválido corretamente rejeitado (HTTP %d).", respBad.StatusCode),
				Created:    map[string]any{"httpStatus": respBad.StatusCode, "response": strings.TrimSpace(string(rawBad))},
			})
		} else {
			add(TestResult{
				Name:       "3. Autenticação — Rejeição de Token Inválido",
				Status:     "FAIL",
				DurationMs: time.Since(t3).Milliseconds(),
				Error:      fmt.Sprintf("Esperado HTTP 401/403 para token inválido, recebido HTTP %d: %s", respBad.StatusCode, strings.TrimSpace(string(rawBad))),
			})
		}
	}

	// 4. Publicação Fan-out no Gateway Interno + 5. Entrega End-to-End no Webhook Receptor + HMAC
	t4 := time.Now()
	waiter := a.registerWaiter(runID)
	defer a.unregisterWaiter(runID)

	msgPayload, _ := json.Marshal(map[string]any{
		"runId":     runID,
		"source":    "hospeda-test-sns",
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	})
	pubReqBody, _ := json.Marshal(map[string]any{
		"event":      a.testEvent,
		"subject":    fmt.Sprintf("Teste SNS Fan-out (%s)", runID),
		"message":    string(msgPayload),
		"attributes": map[string]string{"env": "prod", "source": "hospeda-test-sns"},
	})
	req4, _ := http.NewRequestWithContext(ctx, http.MethodPost, pubEndpoint, bytes.NewReader(pubReqBody))
	req4.Header.Set("Authorization", "Bearer "+a.publishToken)
	req4.Header.Set("Content-Type", "application/json")
	resp4, err4 := a.httpClient.Do(req4)
	if err4 != nil {
		add(TestResult{
			Name:       "4. Publicação Fan-out via Gateway Interno",
			Status:     "FAIL",
			DurationMs: time.Since(t4).Milliseconds(),
			Error:      fmt.Sprintf("Falha de rede ao publicar no SNS: %v", err4),
		})
	} else {
		raw4, _ := io.ReadAll(io.LimitReader(resp4.Body, 8192))
		_ = resp4.Body.Close()
		var parsed4 struct {
			OK      bool `json:"ok"`
			Message struct {
				ID                string           `json:"id"`
				Event             string           `json:"event"`
				JetStreamMirrored bool             `json:"jetStreamMirrored"`
				Deliveries        []map[string]any `json:"deliveries"`
			} `json:"message"`
		}
		_ = json.Unmarshal(raw4, &parsed4)
		created4 := map[string]any{
			"httpStatus":        resp4.StatusCode,
			"messageId":         parsed4.Message.ID,
			"event":             parsed4.Message.Event,
			"jetStreamMirrored": parsed4.Message.JetStreamMirrored,
			"deliveriesCount":   len(parsed4.Message.Deliveries),
			"deliveries":        parsed4.Message.Deliveries,
		}
		report.Created["publishedEvent"] = created4
		if resp4.StatusCode < 200 || resp4.StatusCode >= 300 || parsed4.Message.ID == "" {
			add(TestResult{
				Name:       "4. Publicação Fan-out via Gateway Interno",
				Status:     "FAIL",
				DurationMs: time.Since(t4).Milliseconds(),
				Created:    created4,
				Error:      fmt.Sprintf("Publish SNS retornou HTTP %d: %s", resp4.StatusCode, strings.TrimSpace(string(raw4))),
				Hint:       "Confira SNS_TOPIC_ID, SNS_PUBLISH_TOKEN e se o serviço SNS está habilitado para a conta.",
			})
		} else {
			add(TestResult{
				Name:       "4. Publicação Fan-out via Gateway Interno",
				Status:     "PASS",
				DurationMs: time.Since(t4).Milliseconds(),
				Summary:    fmt.Sprintf("Evento %q publicado (%s) · JetStream=%v · %d entrega(s) acionada(s).", parsed4.Message.Event, parsed4.Message.ID, parsed4.Message.JetStreamMirrored, len(parsed4.Message.Deliveries)),
				Created:    created4,
			})

			// 5. Entrega End-to-End no Webhook Receptor + Verificação HMAC-SHA256
			t5 := time.Now()
			if !a.expectWebhook {
				add(TestResult{
					Name:       "5. Entrega End-to-End (POST /webhook/sns) + HMAC-SHA256",
					Status:     "SKIP",
					DurationMs: 0,
					Summary:    "SNS_EXPECT_WEBHOOK=false — validação de callback desabilitada.",
				})
			} else {
				select {
				case delivered := <-waiter:
					report.Created["webhookDelivered"] = delivered
					if delivered.SignatureValid != nil && !*delivered.SignatureValid {
						add(TestResult{
							Name:       "5. Entrega End-to-End (POST /webhook/sns) + HMAC-SHA256",
							Status:     "FAIL",
							DurationMs: time.Since(t5).Milliseconds(),
							Created:    map[string]any{"delivery": delivered},
							Error:      "Notificação recebida em /webhook/sns, mas a assinatura X-Hospeda-SNS-Signature NÃO bateu com SNS_SIGNING_SECRET.",
							Hint:       "Verifique se SNS_SIGNING_SECRET corresponde ao Signing Secret do tópico (ou ao segredo customizado da assinatura Webhook).",
						})
					} else {
						hmacMsg := "sem segredo configurado"
						if delivered.SignatureValid != nil && *delivered.SignatureValid {
							hmacMsg = "assinatura HMAC-SHA256 VÁLIDA ✓"
						}
						add(TestResult{
							Name:       "5. Entrega End-to-End (POST /webhook/sns) + HMAC-SHA256",
							Status:     "PASS",
							DurationMs: time.Since(t5).Milliseconds(),
							Summary:    fmt.Sprintf("Fan-out entregue ao vivo em /webhook/sns (%s).", hmacMsg),
							Created:    map[string]any{"delivery": delivered},
						})
					}
				case <-time.After(8 * time.Second):
					add(TestResult{
						Name:       "5. Entrega End-to-End (POST /webhook/sns) + HMAC-SHA256",
						Status:     "FAIL",
						DurationMs: time.Since(t5).Milliseconds(),
						Error:      "Nenhuma entrega chegou em POST /webhook/sns dentro de 8 segundos.",
						Hint:       "No painel Serviços → SNS, cadastre uma assinatura Webhook HTTPS apontando para https://<este-container>/webhook/sns (ou defina SNS_EXPECT_WEBHOOK=false se estiver testando apenas outros canais como Discord/Task/E-mail).",
					})
				}
			}
		}
	}

	// 6. Evento secundário para exercício de Filter Policy
	t6 := time.Now()
	fpBody, _ := json.Marshal(map[string]any{
		"event":      "health.filter.check",
		"subject":    "Verificação Filter Policy",
		"message":    fmt.Sprintf(`{"runId":%q,"filtered":true}`, runID),
		"attributes": map[string]string{"env": "filtered-test"},
	})
	req6, _ := http.NewRequestWithContext(ctx, http.MethodPost, pubEndpoint, bytes.NewReader(fpBody))
	req6.Header.Set("Authorization", "Bearer "+a.publishToken)
	req6.Header.Set("Content-Type", "application/json")
	resp6, err6 := a.httpClient.Do(req6)
	if err6 != nil {
		add(TestResult{
			Name:       "6. Publicação de Evento Filter Policy (attributes: env=filtered-test)",
			Status:     "FAIL",
			DurationMs: time.Since(t6).Milliseconds(),
			Error:      fmt.Sprintf("Erro ao publicar evento de filtro: %v", err6),
		})
	} else {
		raw6, _ := io.ReadAll(io.LimitReader(resp6.Body, 4096))
		_ = resp6.Body.Close()
		var parsed6 map[string]any
		_ = json.Unmarshal(raw6, &parsed6)
		report.Created["filterPolicyEvent"] = parsed6
		if resp6.StatusCode >= 200 && resp6.StatusCode < 300 {
			add(TestResult{
				Name:       "6. Publicação de Evento Filter Policy (attributes: env=filtered-test)",
				Status:     "PASS",
				DurationMs: time.Since(t6).Milliseconds(),
				Summary:    "Evento de teste de Filter Policy processado com sucesso pelo motor SNS.",
				Created:    parsed6,
			})
		} else {
			add(TestResult{
				Name:       "6. Publicação de Evento Filter Policy (attributes: env=filtered-test)",
				Status:     "FAIL",
				DurationMs: time.Since(t6).Milliseconds(),
				Error:      fmt.Sprintf("Evento de filtro falhou com HTTP %d: %s", resp6.StatusCode, strings.TrimSpace(string(raw6))),
			})
		}
	}

	if report.Failed > 0 {
		report.Status = "FAIL"
	} else {
		report.Status = "PASS"
	}
	report.DurationMs = time.Since(started).Milliseconds()
	return report
}

func (a *App) authorizeTestRequest(w http.ResponseWriter, r *http.Request) bool {
	if a.testAccessKey == "" {
		return true
	}
	provided := strings.TrimSpace(r.URL.Query().Get("key"))
	if provided == "" {
		provided = strings.TrimSpace(r.Header.Get("X-Test-Key"))
	}
	if len(provided) == len(a.testAccessKey) && subtle.ConstantTimeCompare([]byte(provided), []byte(a.testAccessKey)) == 1 {
		return true
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": "Acesso não autorizado. Informe ?key=<TEST_ACCESS_KEY> ou o cabeçalho X-Test-Key.",
	})
	return false
}

func (a *App) handleTest(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeTestRequest(w, r) {
		return
	}
	report := a.runSuite(r.Context())
	if r.URL.Query().Get("format") == "json" || strings.Contains(r.Header.Get("Accept"), "application/json") {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if report.Status != "PASS" {
			w.WriteHeader(http.StatusInternalServerError)
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if report.Status != "PASS" {
		w.WriteHeader(http.StatusInternalServerError)
	}
	_ = reportTemplate.Execute(w, report)
}

func (a *App) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "service": "hospeda-test-sns"})
	})
	mux.HandleFunc("/webhook/sns", a.handleSNSWebhook)
	mux.HandleFunc("/test", a.handleTest)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		http.Redirect(w, r, "/test", http.StatusFound)
	})
	return mux
}

var reportTemplate = template.Must(template.New("report").Funcs(template.FuncMap{
	"prettyJSON": func(v any) string {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return fmt.Sprintf("%v", v)
		}
		return string(b)
	},
}).Parse(`<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.Service}} — Diagnóstico /test</title>
<style>
  :root{--bg:#071b33;--card:#0d233e;--dark:#041224;--line:#183860;--lime:#b9ef55;--cyan:#56d8ef;--muted:#8fa6be;--red:#f87171;--amber:#fde047}
  *{box-sizing:border-box}
  body{margin:0;padding:24px 16px 48px;background:var(--bg);color:#f0f5fa;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;line-height:1.5}
  .wrap{max-width:1040px;margin:0 auto}
  .hero{background:linear-gradient(135deg,#0b2341,#051324);border:1px solid var(--line);border-radius:14px;padding:22px 24px;margin-bottom:18px;display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap}
  .eyebrow{font-size:11px;font-weight:800;letter-spacing:1.4px;text-transform:uppercase;color:var(--cyan)}
  h1{margin:4px 0 6px;font-size:22px}
  .meta{font-size:12.5px;color:var(--muted)}
  .actions{display:flex;gap:8px;flex-wrap:wrap}
  .btn{display:inline-flex;align-items:center;gap:6px;padding:9px 14px;border-radius:8px;font-weight:700;font-size:13px;text-decoration:none;border:1px solid var(--line);color:#f0f5fa;background:#0a203b}
  .btn.primary{background:var(--lime);color:#06182c;border-color:var(--lime)}
  .banner{padding:14px 18px;border-radius:12px;margin-bottom:18px;font-weight:700;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px}
  .banner.PASS{background:rgba(185,239,85,.12);border:1px solid rgba(185,239,85,.45);color:var(--lime)}
  .banner.FAIL{background:rgba(248,113,113,.14);border:1px solid rgba(248,113,113,.5);color:#fecaca}
  .kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:18px}
  .kpi{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
  .kpi small{display:block;font-size:11px;text-transform:uppercase;letter-spacing:.8px;color:var(--muted)}
  .kpi strong{font-size:24px;display:block;margin-top:4px}
  .card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:18px;margin-bottom:16px}
  .card h2{margin:0 0 12px;font-size:16px;color:#fff}
  .test-item{background:var(--dark);border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin-bottom:10px}
  .test-item.FAIL{border-color:rgba(248,113,113,.55)}
  .test-item.PASS{border-color:rgba(185,239,85,.35)}
  .test-head{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}
  .badge{padding:3px 10px;border-radius:999px;font-size:11px;font-weight:800;letter-spacing:.5px}
  .badge.PASS{background:rgba(185,239,85,.16);color:var(--lime);border:1px solid rgba(185,239,85,.4)}
  .badge.FAIL{background:rgba(248,113,113,.18);color:#fca5a5;border:1px solid rgba(248,113,113,.45)}
  .badge.SKIP{background:rgba(253,224,71,.14);color:var(--amber);border:1px solid rgba(253,224,71,.35)}
  .summary{margin:8px 0 0;font-size:13px;color:#cbd5e1}
  .errbox{margin-top:10px;padding:10px 12px;border-radius:8px;background:rgba(127,29,29,.4);border:1px solid rgba(248,113,113,.45);color:#fecaca;font-size:12.5px}
  .hint{margin-top:6px;color:#fde68a;font-size:12px}
  pre{margin:10px 0 0;padding:10px 12px;border-radius:8px;background:#030d1a;border:1px solid #132c4c;color:#9ec5ee;font-size:12px;overflow:auto;max-height:260px;white-space:pre-wrap;word-break:break-word}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <div>
      <div class="eyebrow">HOSPEDA APP · VALIDAÇÃO AO VIVO (/test)</div>
      <h1>{{.Service}}</h1>
      <div class="meta">Run ID: <code>{{.RunID}}</code> · Container: <code>{{.Hostname}}</code> · Executado em {{.ExecutedAt}} ({{.DurationMs}} ms)</div>
    </div>
    <div class="actions">
      <a class="btn primary" href="/test">↻ Rodar Testes Novamente</a>
      <a class="btn" href="/test?format=json">📄 Ver JSON</a>
    </div>
  </div>
  <div class="banner {{.Status}}">
    <span>{{if eq .Status "PASS"}}✅ TODOS OS TESTES PASSARAM COM SUCESSO{{else}}❌ FALHAS DETECTADAS — VERIFIQUE AS MENSAGENS DE ERRO ABAIXO{{end}}</span>
    <span>{{.Passed}} passou · {{.Failed}} falhou · {{.Skipped}} pulado</span>
  </div>
  <div class="kpis">
    <div class="kpi"><small>Aprovados</small><strong style="color:var(--lime)">{{.Passed}}</strong></div>
    <div class="kpi"><small>Falhas</small><strong style="color:var(--red)">{{.Failed}}</strong></div>
    <div class="kpi"><small>Pulados</small><strong style="color:var(--amber)">{{.Skipped}}</strong></div>
    <div class="kpi"><small>Tempo Total</small><strong style="color:var(--cyan)">{{.DurationMs}} ms</strong></div>
  </div>
  <div class="card">
    <h2>🧪 Testes Realizados</h2>
    {{range .Tests}}
    <div class="test-item {{.Status}}">
      <div class="test-head">
        <strong>{{.Name}}</strong>
        <div><span class="badge {{.Status}}">{{.Status}}</span> <span class="meta">{{.DurationMs}} ms</span></div>
      </div>
      {{if .Summary}}<p class="summary">{{.Summary}}</p>{{end}}
      {{if .Error}}
      <div class="errbox">
        <strong>Erro:</strong> {{.Error}}
        {{if .Hint}}<div class="hint"><strong>💡 Como corrigir:</strong> {{.Hint}}</div>{{end}}
      </div>
      {{end}}
      {{if .Created}}<pre>{{prettyJSON .Created}}</pre>{{end}}
    </div>
    {{end}}
  </div>
  <div class="card">
    <h2>📦 Informações Criadas &amp; Configuração Ativa</h2>
    <pre>{{prettyJSON .Created}}</pre>
    <pre>{{prettyJSON .Config}}</pre>
  </div>
</div>
</body>
</html>`))

func main() {
	app := newAppFromEnv()
	port := envOr("PORT", "8080")
	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           app.routes(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
	}
	log.Printf("[hospeda-test-sns] escutando em :%s (rota pública: /test)", port)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("erro fatal servidor HTTP: %v", err)
	}
}
