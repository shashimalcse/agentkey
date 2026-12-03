# API reference

agentkeyd serves HTTP with JSON on a unix socket, `<data>/agentkeyd.sock`, readable only by its
user. The host name in URLs is ignored.

```bash
curl --unix-socket "$HOME/Library/Application Support/agentkey/agentkeyd.sock" \
  -H "Authorization: AgentKey $TOKEN" http://agentkey/v1/identities/my-agent
```

## Authentication

Every call except `/v1/health` sends `Authorization: AgentKey <token>`, where the token comes from
`agentkey grant`. A token is valid for one identity and carries [scopes](architecture.md#clients-and-scopes).
Each call is written to the identity's `audit.log` with the client's name and process ID.

## Errors

Errors are JSON, `{"error": "<reason>"}`:

| Status | Meaning |
|---|---|
| `400` | Malformed request, or an ambiguous or unknown choice (for example, which key or issuer) |
| `401` | Missing or unknown token |
| `403` | The token lacks the scope, or the key's policy refuses the signature |
| `404` | No such identity or key |
| `500` | The identity's files couldn't be read |
| `503` | A key store or upstream server failed |

## Endpoints

| Endpoint | Scope | |
|---|---|---|
| `GET /v1/health` | none | Service version |
| `GET /v1/identities/{id}` | any | Public keys, AAuth agent, provider, servers, token expiry |
| `GET /v1/identities/{id}/keys` | `keys` | The identity's keys |
| `POST /v1/identities/{id}/keys` | `keys` | Create a memory key |
| `POST /v1/identities/{id}/keys/{key}/sign/jws` | `keys` | Sign a JWS |
| `POST /v1/identities/{id}/keys/{key}/sign/http-message` | `keys` | Sign an HTTP message |
| `POST /v1/identities/{id}/oauth/client-assertion` | `oauth` | Sign a client assertion |
| `GET /v1/identities/{id}/oauth/jwks` | any | The `oauth-client` keys' JWK Set |
| `POST /v1/identities/{id}/aauth/sign-request` | `aauth` | Sign a request as the identity's agent |
| `POST /v1/identities/{id}/aauth/challenge` | `aauth` | Interpret a server's AAuth challenge |

### `POST /v1/identities/{id}/keys`

Creates an `aauth-ephemeral` key in memory (Ed25519). Request `{"purpose": "aauth-ephemeral"}`;
response: the key's name and public JWK.

### `POST /v1/identities/{id}/keys/{key}/sign/jws`

| Field | |
|---|---|
| `header` | Protected header fields, such as `typ`. agentkey sets `alg`, and `jwk` or `kid` as the purpose requires |
| `claims` | The payload |

Response: `{"jws": "<compact JWS>"}`.

### `POST /v1/identities/{id}/keys/{key}/sign/http-message`

Signs an HTTP request (RFC 9421) with a `Signature-Key` header.

| Field | |
|---|---|
| `method`, `url` | The exact method and URL. The signed `@authority` is the URL's host as written |
| `headers` | Headers that will be sent |
| `body` | Base64 of the exact body bytes, if any |
| `signature_key` | `{"scheme": "hwk" \| "jwt" \| "jkt-jwt", "jwt": "<token>"}` |
| `components` | Extra components to cover |

Response: `{"headers": {...}}`, the headers to add (`Signature`, `Signature-Input`,
`Signature-Key`, `Content-Digest`).

### `POST /v1/identities/{id}/oauth/client-assertion`

| Field | |
|---|---|
| `issuer` | The issuer identifier of the server the assertion is for. Optional when the key has one |
| `key` | The `oauth-client` key. Optional when the identity has one |

Response: `assertion`, `client_assertion_type`, `expires_at`, `key`, `client_id`, `issuer`. See
[OAuth](oauth.md).

### `GET /v1/identities/{id}/oauth/jwks`

The public JWK Set of the identity's `oauth-client` keys, each with `kid`, `use` and `alg`.
`?key=NAME` returns one key.

### `POST /v1/identities/{id}/aauth/sign-request`

| Field | |
|---|---|
| `method`, `url`, `headers`, `body` | As for `sign/http-message` |

Refreshes the agent token if needed, then responds `{"headers": {...}}`. See [AAuth](aauth.md).

### `POST /v1/identities/{id}/aauth/challenge`

| Field | |
|---|---|
| `method`, `url` | The request that was challenged |
| `status` | The response status |
| `headers` | The response headers (`AAuth-Requirement`, `Signature-Error`) |

Response: `{"action": "retry" | "fail", "reason": "..."}`.
