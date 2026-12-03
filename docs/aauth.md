# AAuth

[AAuth](https://datatracker.ietf.org/doc/draft-hardt-oauth-aauth-protocol/) gives an agent its own
identity: an agent provider vouches for it with short-lived agent tokens, and the agent signs each
HTTP request with a key bound to the token. agentkey implements the agent side
(draft-hardt-oauth-aauth-protocol-11, draft-hardt-aauth-bootstrap-02) for **agent identity**:
resources that accept a verified agent. Flows that need a person server or auth tokens are not
supported yet.

## How agentkey runs AAuth

An identity has two kinds of keys:

- A **durable key**, created at enrollment and kept for the agent's lifetime, in the Secure Enclave
  when available. It only enrolls and vouches for ephemeral keys; it never signs requests.
- **Ephemeral keys**, created in memory for each token. Each signs requests for one token's life.

```
enroll    durable key ──hwk──► POST <provider>/ap/token            → agent identifier
refresh   new ephemeral key; durable key signs a naming JWT for it
          ephemeral key ──jkt-jwt──► POST <provider>/ap/refresh     → agent token (cnf = ephemeral key)
request   ephemeral key ──jwt + agent token──► https://resource/…   → resource verifies both
```

The AAuth module does all of this inside agentkeyd. The agent only asks for each request to be
signed; agentkey refreshes the token when needed (5 minutes before it expires) and uses a new
ephemeral key for every token.

## Set up

**1. Enroll** with the agent provider, using the one-time code it gives you:

```bash
agentkey aauth enroll my-agent --provider https://provider.example --code <code>
```

This creates the durable key (`--store auto`: the Secure Enclave when available; `--user-presence`
asks for Touch ID on each use) and enrolls it. If the provider refuses, the key is deleted. The
agent identifier, such as `aauth:my-agent@provider.example`, is saved with the identity.

**2. List the servers** the agent may sign requests for. A request to any other URL is refused:

```bash
agentkey aauth servers my-agent add https://notes.example/mcp
```

A server entry covers its path and everything below it on the same scheme and host.

**3. Give the agent access** with the `aauth` scope (the default):

```bash
agentkey grant my-agent --client my-agent --out ~/.my-agent/agentkey.token
```

## Sign requests from the agent

For each request to an AAuth server, the agent sends the exact request to agentkey and adds the
headers it gets back (`Signature`, `Signature-Input`, `Signature-Key`, and `Content-Digest` for a
body):

```bash
SOCK="$HOME/Library/Application Support/agentkey/agentkeyd.sock"
curl -s --unix-socket "$SOCK" -H "Authorization: AgentKey $(cat ~/.my-agent/agentkey.token)" \
  -d '{"method": "POST", "url": "https://notes.example/mcp",
       "headers": {"Content-Type": "application/json"},
       "body": "eyJqc29ucnBjIjoiMi4wIn0="}' \
  http://agentkey/v1/identities/my-agent/aauth/sign-request
```

`body` is the base64 of the exact bytes that will be sent, and `url` the exact URL: the signature
covers `@method`, `@authority` (the host as sent), `@path`, `@query` when present, the
`Signature-Key`, and `Content-Digest` and `Content-Type` with a body.

If the server answers `401` (or `202`) with an `AAuth-Requirement` or `Signature-Error` header,
pass the response to `aauth/challenge`. It answers `retry` (sign the request again and resend) or
`fail`:

| Challenge | agentkey's response |
|---|---|
| `Signature-Error: invalid_input` | `retry`, covering the components the server asked for (remembered for that origin) |
| `Signature-Error: expired_jwt`, `revoked_jwt` | `retry` with a fresh agent token |
| `Signature-Error: clock_skew` | `retry` |
| `AAuth-Requirement: requirement=agent-token` | `retry` |
| Anything needing a person server or auth token | `fail` |

In an HTTP client with an authentication hook (Python's `httpx.Auth`, a `fetch` wrapper), this is a
few dozen lines.

## Without the module

A client with the `keys` scope can run the protocol itself through the core: create a memory key
(`POST …/keys`), have the durable key sign the naming JWT (`sign/jws`), and sign the refresh and
the requests with the ephemeral key (`sign/http-message`). The same policies apply, so the client
can't use the durable key on requests or present a token issued to anyone else. See the
[API reference](api.md).

## Rotate or move an identity

| Task | Command |
|---|---|
| Replace the durable key (for example, to move to the Secure Enclave) | `agentkey aauth rekey my-agent --code <code> [--store secure-enclave]`: enrolls a new key under the same agent name, switches to it and deletes the old one. Clients and servers stay. Remove the old key's enrollment at the provider |
| Take over an identity enrolled elsewhere | `agentkey aauth import my-agent DIR`, where `DIR` holds `durable.key` (PKCS#8 PEM) and `enrollment.json` (`agent_provider`, `agent`) |
| Retire an identity | `agentkey retire my-agent` deletes it and its keys. AAuth has no revocation endpoint: also remove the enrollment at the provider |

## What the policies enforce

- The durable key signs only naming JWTs for ephemeral keys this identity holds inside agentkey
  (at most 10 minutes long), and enrollment requests to the identity's provider.
- An ephemeral key signs only requests to the identity's servers with the identity's own agent
  token (issued by its provider, for its agent, bound to that key), and refresh requests that name
  itself.

So a compromised agent can't get an agent token for a key it holds, can't use the durable key on a
resource, can't sign for servers outside the list, and can't make agentkey's keys speak for
another agent. These properties are [proved in Tamarin](../formal/README.md#aauth).
