# OAuth client authentication (`private_key_jwt`)

An agent that is an OAuth client can authenticate to an authorization server with a signed JWT,
the `private_key_jwt` method (RFC 7523, OpenID Connect Core §9). agentkey holds the key and signs
the assertion; the agent sends it with its token request.

Assertions follow [RFC 10070](https://www.rfc-editor.org/rfc/rfc10070.html), which updates RFC 7523:

```json
{ "typ": "client-authentication+jwt", "alg": "ES256", "kid": "<RFC 7638 thumbprint>" }
{ "iss": "my-agent", "sub": "my-agent", "aud": "https://as.example.com",
  "iat": 1796301585, "exp": 1796301645, "jti": "bv4SvOp21ZfbxUlkbobkMQ" }
```

## Set up

**1. Create a key** with the client ID and the issuer identifier of the authorization server:

```bash
agentkey key create my-agent as --purpose oauth-client \
  --client-id my-agent --issuer https://as.example.com
```

The key is ES256, in the Secure Enclave when available. `--issuer` is the server's **issuer
identifier** (the `issuer` in its RFC 8414 metadata), not its token endpoint. Repeat `--issuer` if
the same key is registered with several servers.

**2. Register the public key** with the authorization server, as the client's `jwks`:

```bash
agentkey oauth jwks my-agent
```

Each key's `kid` is its RFC 7638 thumbprint, which assertions carry too. If the server assigns the
client ID during registration, record it afterwards:

```bash
agentkey oauth set my-agent as --client-id <assigned id>
```

**3. Give the agent access**, with the `oauth` scope:

```bash
agentkey grant my-agent --client my-agent --scope oauth --out ~/.my-agent/agentkey.token
```

## Get a token

Before each token request, the agent asks agentkey for an assertion and sends it to the token
endpoint. From the agent, over the [local API](api.md):

```bash
SOCK="$HOME/Library/Application Support/agentkey/agentkeyd.sock"
curl -s --unix-socket "$SOCK" -H "Authorization: AgentKey $(cat ~/.my-agent/agentkey.token)" \
  -d '{"issuer": "https://as.example.com"}' \
  http://agentkey/v1/identities/my-agent/oauth/client-assertion
```

```json
{ "assertion": "eyJ...", "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
  "expires_at": 1796301645, "key": "as", "client_id": "my-agent", "issuer": "https://as.example.com" }
```

Then, for example with the client credentials grant:

```bash
curl -s https://as.example.com/token \
  -d grant_type=client_credentials -d scope=notes:read \
  -d client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer \
  --data-urlencode client_assertion=eyJ...
```

`agentkey oauth assertion my-agent` prints an assertion from the command line, for testing.

`key` and `issuer` may be left out when the identity has one `oauth-client` key and that key one
issuer. Each assertion is valid for 60 seconds, or for the key's `--max-lifetime` if shorter, and
has a fresh `jti`, so servers that track `jti` accept it once.

## Always name the issuer of the server you're calling

When a key is registered with more than one authorization server, the caller must ask for the
**issuer of the server it will send the assertion to**, taken from that server's validated
metadata (RFC 8414 §3.3), never another value from the metadata such as its token endpoint.

A malicious server can publish another server's identifier as its token endpoint. A client that
used that value as the audience would hand the malicious server an assertion it can replay at the
other server: the *audience injection* attack (Hosseyni, Küsters and Würtele,
[ePrint 2025/629](https://eprint.iacr.org/2025/629)) that RFC 10070 fixes. agentkey only signs
for issuers configured on the key, but it can't tell which of them the caller is talking to; that
choice is the caller's. The [formal model](../formal/README.md#oauth-private_key_jwt) shows both
halves are needed.

## What the policy enforces

Signing through the module or directly through the core (`sign/jws`, scope `keys`), an
`oauth-client` key signs only assertions with:

- `typ` `client-authentication+jwt` (or none; agentkey sets it);
- `iss` and `sub` equal to the key's client ID;
- `aud` a single string, one of the key's issuers. Token endpoint URLs and arrays are refused;
- `exp` within the key's maximum lifetime (default 5 minutes); `iat`, if present, within 60
  seconds of now; `nbf`, if present, not in the future;
- a `jti` of at least 8 characters.

## Limitations

- Authorization servers that require the token endpoint URL as `aud` are not supported. RFC 10070
  forbids it, and it is what audience injection relies on.
- agentkey doesn't register clients for you; use the server's console or its registration
  endpoint with the JWK Set from `agentkey oauth jwks`.
- Keys created before 0.5.0 used `audiences`; they sign nothing until given issuers with
  `agentkey oauth set ID KEY --issuer URL`.
