# DPoP proofs

[DPoP](https://www.rfc-editor.org/rfc/rfc9449.html) (RFC 9449) binds access tokens to a key: the
client sends a fresh signed proof with each request. agentkey holds the DPoP key and signs proofs
through the core's JWS endpoint. A module that builds proofs for you is on the
[roadmap](../README.md#roadmap).

## Set up

Create a `dpop` key and list the origins it may sign proofs for:

```bash
agentkey key create my-agent dp --purpose dpop --origin https://api.example.com
agentkey grant my-agent --client my-agent --scope keys --out ~/.my-agent/agentkey.token
```

The key is ES256, in the Secure Enclave when available. Origins are `scheme://host[:port]`.

## Sign a proof

Send the proof's claims to `sign/jws` with `typ` `dpop+jwt`; agentkey adds `alg` and the key's
public `jwk` to the header:

```bash
SOCK="$HOME/Library/Application Support/agentkey/agentkeyd.sock"
curl -s --unix-socket "$SOCK" -H "Authorization: AgentKey $(cat ~/.my-agent/agentkey.token)" \
  -d '{"header": {"typ": "dpop+jwt"},
       "claims": {"htm": "GET", "htu": "https://api.example.com/v1/items",
                  "iat": 1796301585, "jti": "f9c2a7e1d3b4"}}' \
  http://agentkey/v1/identities/my-agent/keys/dp/sign/jws
```

```json
{ "jws": "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Li4ufX0..." }
```

Send it as the `DPoP` header. When the resource server issues a nonce, include `nonce`; when
presenting an access token, include its hash as `ath`.

## What the policy enforces

A `dpop` key signs only proofs with:

- header `typ` `dpop+jwt`, and `jwk` (if given) equal to this key;
- no claims other than `htm`, `htu`, `iat`, `jti`, `ath` and `nonce`;
- `htm` an upper-case HTTP method;
- `htu` an absolute URL without query or fragment, under one of the key's origins;
- `iat` within 60 seconds of now;
- a `jti` of at least 8 characters.

A compromised agent can therefore get proofs only for the configured origins, and only ones that
are fresh.
