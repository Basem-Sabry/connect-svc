# chatwoot-gateway

A Spring Boot gateway that fronts Chatwoot and **owns authentication**. The browser talks only to
this service; Chatwoot needs no browser reachability at all.

| | |
|---|---|
| Java | 21 |
| Spring Boot | 4.1.2 |
| Port | **8081** (8080 is taken by GreenMail's REST API) |

## Why it exists

Without a gateway, a browser client must hold Chatwoot's `api_access_token`. That token is a
**long-lived personal access token that does not rotate per request** — held in `localStorage`,
one XSS compromises the account permanently, and there is no revocation short of rotating it by
hand.

With the gateway, the browser holds an opaque session id in an **HttpOnly cookie**. Both Chatwoot
tokens stay server-side. An XSS can at most ride the session until it expires; it cannot exfiltrate
a credential that outlives it.

```
Browser ──HttpOnly cookie──▶ Gateway :8081 ──api_access_token──▶ Chatwoot :3000
                                      └──pubsub_token (injected)──▶ /cable
```

## Running

Chatwoot must be up first, then:

```bash
mvn spring-boot:run
```

Health: `curl http://localhost:8081/actuator/health`

## Endpoints

### Auth

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/auth/login` | `{email, password}` → sets the session cookie |
| POST | `/api/auth/logout` | Clears the session and expires the cookie |
| GET | `/api/auth/me` | The signed-in user, for restoring state after a reload |

The login response deliberately contains **no tokens**:

```json
{ "id": 37, "name": "Dev Agent", "email": "dev-agent@local.test",
  "role": "administrator", "accountId": 1, "isAdministrator": true,
  "accounts": [ { "id": 1, "name": "Acme", "role": "administrator" } ] }
```

`AuthController.publicView` is the method to guard in review — adding either token there would
undo the whole design.

### Proxy

Everything else under `/api/**` is forwarded to Chatwoot with the token attached and the **account
id injected from the session**:

| Gateway | Chatwoot |
|---|---|
| `/api/conversations` | `/api/v1/accounts/{accountId}/conversations` |
| `/api/inboxes` | `/api/v1/accounts/{accountId}/inboxes` |
| `/api/account` | `/api/v1/accounts/{accountId}` |
| `/api/profile/availability` | `/api/v1/profile/availability` *(not account-scoped)* |
| `/api/v2/reports/summary` | `/api/v2/accounts/{accountId}/reports/summary` |

A client never supplies an account id, so it cannot reach another tenant's data by editing a path
segment. Chatwoot's status codes and error bodies pass through unchanged.

### Webhooks

Chatwoot is the ONLY party with a public webhook. It posts its events here, and the gateway
pushes them down the websocket each browser already holds:

```
provider ──▶ Chatwoot ──webhook──▶ Gateway /webhooks/chatwoot ──socket──▶ browser
```

| Header | Meaning |
|---|---|
| `X-Chatwoot-Signature` | `sha256=<hex>` HMAC over `"<timestamp>.<raw body>"` |
| `X-Chatwoot-Timestamp` | Unix seconds, inside the signed string |
| `X-Chatwoot-Delivery` | UUID per delivery |

Secrets are a **list** (`gateway.webhook.secrets`, in the gitignored `application-local.yml`),
because Chatwoot issues a separate one per webhook and per API channel. A single value would
verify one sender and silently reject the rest — and for an API inbox a rejected delivery marks
the agent message *failed*, so the symptom would be remote from the cause.

Events are re-broadcast under a **`gateway.` prefix** (`gateway.message_created`). That is
deliberate: Chatwoot also delivers its own events over ActionCable, which this gateway relays
verbatim as `message.created`. Without the prefix a frontend would handle the same event twice,
once from each path.

Constraints from Chatwoot's sender: the delivery timeout is **5 seconds** and there is **no
retry**, so handling must be quick and must not assume a second chance.

### Websocket

`ws://localhost:8081/cable` — same path as Chatwoot, so a frontend switching over changes only the
host.

The browser subscribes with **no credentials**:

```json
{ "command": "subscribe", "identifier": "{\"channel\":\"RoomChannel\"}" }
```

The gateway rewrites that frame, adding `pubsub_token`, `account_id` and `user_id` from the
session, and relays Chatwoot's frames back untouched. Two details make this more than a byte pipe:

- `identifier` is a JSON **string** nested inside the JSON frame — double-encoded. It must be
  parsed, modified and re-encoded as a string, or Chatwoot rejects the subscription.
- Chatwoot rejects the subscription unless `user_id` and `account_id` both match the token's
  owner, so all three values must come from one session.

The handshake is authenticated by the cookie (an upgrade request is ordinary HTTP, so HttpOnly
cookies are sent), and an unauthenticated or forged cookie is refused before any upstream socket
is opened.

## Verified behaviour

Each of these was executed against a live Chatwoot, not assumed:

| Check | Result |
|---|---|
| Login, wrong password | `401`, Chatwoot's own message passed through |
| Login, correct | `200` + HttpOnly cookie; **body contains no tokens** |
| `/api/conversations` with cookie | `200`, account scope injected |
| `/api/agents`, `/api/inboxes`, `/api/account` | `200` |
| Any `/api/**` without a cookie | `401` |
| Cable subscribe with no credentials | `confirm_subscription` — gateway injected all three |
| Cable handshake with no cookie | Refused |
| Cable handshake with a forged cookie | Refused |
| Live event through the relay | Delivered |
| After logout | `me` and `conversations` both `401` |

## Limitations

- **Sessions are in memory.** They are lost on restart and not shared between instances, so this
  cannot be horizontally scaled as written. Everything goes through `SessionStore.find/create/remove`,
  so moving to Redis is a change to that one class — do it before running more than one instance.
- **No CSRF protection.** A cookie-authenticated API needs it as soon as any state-changing request
  can be triggered cross-site. `SameSite=Lax` blocks the common cases, but a double-submit token
  or `SameSite=Strict` is the real fix.
- **`secure: false`** so plain `http://localhost` works. **Set it to `true` in production**, and
  note that a cross-site frontend needs `SameSite=None`, which *requires* `secure: true`.
- **No rate limiting on `/api/auth/login`.** Chatwoot throttles its own endpoints, but the gateway
  adds no protection of its own against credential stuffing.
- **No multi-account switching.** The session pins one `accountId` at login. Users belonging to
  several accounts would need a switch endpoint that re-scopes the session.
- **Streaming is buffered.** The proxy reads whole bodies into memory, which is fine for JSON but
  unsuitable for large file downloads.
