<div align="center">

# 🔔 hospeda-test-sns

**Validador End-to-End do Serviço SNS (Fan-out sobre NATS + JetStream) na [Hospeda App Soluções](https://host.hospeda.app)**

[![Go 1.24](https://img.shields.io/badge/Go-1.24%20Stdlib-00ADD8?style=for-the-badge&logo=go&logoColor=white)](https://go.dev)
[![Docker Alpine](https://img.shields.io/badge/Docker-Alpine%20~12MB-2496ED?style=for-the-badge&logo=docker&logoColor=white)](./Dockerfile)
[![Rota Pública](https://img.shields.io/badge/Rota%20P%C3%BAblica-GET%20%2Ftest-b9ef55?style=for-the-badge&logoColor=071b33)](#endpoints-públicos)
[![Hospeda App](https://img.shields.io/badge/Hospeda%20App-Documenta%C3%A7%C3%A3o-071b33?style=for-the-badge)](https://host.hospeda.app/docs)

</div>

---

Projeto de teste oficial em **Go 1.24 (stdlib puro, zero dependências externas)** para validar o funcionamento completo do serviço **SNS · Notificações Fan-out (1→N)** na **Hospeda App Soluções**.

## O que a rota pública `GET /test` valida
1. **DNS & Conectividade TCP (`sns-http:4223`):** confirma resolução do hostname interno e acesso ao gateway `:4223`.
2. **Segurança — Bloqueio de Acesso Externo (`403 Forbidden`):** confirma que `POST https://host.hospeda.app/hooks/sns/topics/<TOPIC_ID>/publish` retorna `403`.
3. **Autenticação — Token Inválido Rejeitado (`401`):** envia token inválido no gateway interno e valida rejeição.
4. **Publicação Fan-out (`POST http://sns-http:4223/hooks/sns/topics/<TOPIC_ID>/publish`):** publica evento JSON com atributos (`env: "prod"`), exibe `messageId`, `jetStreamMirrored` e entregas disparadas.
5. **Entrega End-to-End em `POST /webhook/sns` + Validação HMAC-SHA256:** aguarda o disparo real do fan-out chegar ao receptor do próprio container e valida `X-Hospeda-SNS-Signature` (`HMAC-SHA256(secret, timestamp + "." + rawBody)`), `X-Hospeda-SNS-Timestamp`, `X-Hospeda-SNS-Event` e `X-Hospeda-SNS-Message-Id`.
6. **Publicação de Evento de Teste de Filter Policy:** envia segundo evento com `attributes: {"env":"filtered-test"}` para conferir comportamento de filtragem.

## Variáveis de Ambiente na Hospeda App
| Variável | Obrigatória | Exemplo |
| --- | --- | --- |
| `PORT` | Não | `8080` |
| `SNS_INTERNAL_URL` | Não | `http://sns-http:4223` |
| `SNS_TOPIC_ID` | **Sim** | `sns-...` |
| `SNS_PUBLISH_TOKEN` | **Sim** | `snst_...` |
| `SNS_SIGNING_SECRET` | Recomendado | segredo HMAC do tópico |
| `PUBLIC_PANEL_URL` | Não | `https://host.hospeda.app` |
| `TEST_ACCESS_KEY` | Opcional | chave para proteger `/test` (`?key=...` ou header `X-Test-Key`) |

## Endpoints Públicos
- `GET /test` — Dashboard visual completo com status, eventos publicados, assinaturas recebidas e erros detalhados.
- `GET /test?format=json` — Relatório JSON estruturado (`200` PASS / `500` FAIL).
- `POST /webhook/sns` — Receptor Webhook HTTPS com validação HMAC-SHA256.
- `GET /health` — Healthcheck do container.

## Como publicar na Hospeda App
1. Crie um tópico em **Serviços → SNS** e copie `SNS_TOPIC_ID`, `SNS_PUBLISH_TOKEN` e `SNS_SIGNING_SECRET`.
2. Suba este repositório em um container porta `8080` com essas variáveis na aba **Variáveis (.env)**.
3. No tópico SNS, crie uma assinatura **🌐 Webhook HTTPS** apontando para `https://<seu-container>/webhook/sns` com autenticação **HMAC-SHA256**.
4. Acesse `https://<seu-container>/test` (ou `/test?format=json`) para rodar toda a validação ao vivo.

---

### Suíte Oficial de Validadores Hospeda App
[`⏱️ Task`](https://github.com/hospedaapp/hospeda-test-task) · [`📡 Pub/Sub`](https://github.com/hospedaapp/hospeda-test-pubsub) · [`🔔 SNS`](https://github.com/hospedaapp/hospeda-test-sns) · [`🪣 Storage S3`](https://github.com/hospedaapp/hospeda-test-storage-s3)
