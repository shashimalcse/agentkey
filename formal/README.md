# Formal verification

Symbolic models of agentkey and the protocols it signs for, checked with
[Tamarin](https://tamarin-prover.com). A model states what agentkey promises as lemmas and the
prover either proves each one for every execution (any number of keys, servers and sessions) or
returns an attack trace.

## Threat model

* The **network** belongs to the attacker (Dolev-Yao): it reads, drops, replays and forges any
  message it can build. TLS to an honest server is modelled as a secure channel.
* The attacker may run its own **authorization servers and resources**, with any metadata, and
  register agents there.
* The attacker may **take over the agent process**. It then holds the agent's client token and
  can call agentkey as often as it likes, but only through agentkey's API: it can't read keys.
* **Keys don't leak** (Secure Enclave, or a 0600 file the attacker can't read). A model may add a
  reveal rule to show what changes when they do.
* Cryptography is perfect: signatures can't be forged without the private key.

## Goals

| | Goal | Statement |
|---|---|---|
| G1 | Bounded signing | A caller with a client token gets only signatures the policy of the key's purpose allows. |
| G2 | OAuth client authentication | An honest authorization server accepts an assertion for client C only if C's agent made it for that server, unless the agent was taken over. Each assertion is accepted once. |
| G3 | OAuth under takeover | With the agent taken over, assertions are accepted only by servers the key is registered with, and are never forged. |
| G4 | AAuth | A taken-over agent can't get an agent token bound to a key it controls, can't use the durable key on resources, signs only for the identity's own servers, and only as the identity's own agent. |
| G5 | No cross-protocol use | A signature made under one purpose is never accepted by a verifier of another protocol. |
| G6 | Revocation | After `revoke` or `retire`, a client token gets no new signatures. |
| G7 | Recovery | Once a taken-over agent is cleaned up, what the attacker obtained expires within a known time (60 s for assertions, 10 min for naming JWTs). |

G7 is about time, which Tamarin doesn't model; it is covered by policy tests. G6 and the daemon's
own state (rekey, refresh, reload under crashes and concurrency) are better suited to TLA+.

## Models

| Model | Goals | Status |
|---|---|---|
| [`oauth_private_key_jwt.spthy`](oauth_private_key_jwt.spthy) | G1, G2, G3 | 16 variants proved, below |
| [`aauth.spthy`](aauth.spthy) | G1, G4 | 4 variants proved, below |
| All purposes together | G5 | planned |

## Results: `private_key_jwt`

The model has an agent whose client key is in agentkey, honest authorization servers, and servers
run by the attacker with any metadata. Four flags switch one choice each:

* `ALLOWLIST_ISSUER`: agentkey's allowlist holds the issuers of the servers a key is registered
  with. Without it, it holds each server's token endpoint value, as `audiences` allows today.
* `AGENT_ISSUER`: the agent asks for the issuer of the server it's sending to (RFC 10070).
  Without it, for that server's token endpoint value from its metadata.
* `AS_STRICT`: honest servers accept only their issuer as `aud` (RFC 10070). Without it, also
  their token endpoint URL.
* `KEY_PER_AS`: a key is registered with one server. Without it, with several (as with Client ID
  Metadata Documents, where one document's keys are trusted by every server).

| Allowlist | Agent asks for | Key | G2 client authentication | G3 scope under takeover |
|---|---|---|---|---|
| token endpoints (today) | token endpoint | shared | **attack** | **attack** |
| token endpoints | issuer | shared | proved | **attack** |
| issuers | token endpoint | shared | **attack** | proved |
| issuers | issuer | shared | proved | proved |
| any | any | one per server | proved | proved |

Each row holds for both legacy and strict servers; `no_forgery` is proved in all 16 variants. The
mixed rows are there to split the two guarantees; in them an honest agent can't always
authenticate (the `executable` lemma fails), since it asks for values the allowlist doesn't hold.

**The attack** (audience injection, Hosseyni, Küsters and Würtele, ePrint 2025/629): the agent's
key is registered with honest server A and with the attacker's server M. M publishes A's issuer as
its token endpoint. The agent, talking to M, asks agentkey for an assertion with that audience;
it's on the allowlist, so agentkey signs; M replays it at A, which accepts it as the agent.

**What it means for agentkey**

* G3 is agentkey's own guarantee: if the allowlist holds only issuers, a taken-over agent can only
  get assertions accepted by servers the key is registered with. Today's `audiences` don't give it.
* G2 also needs the caller to ask for the issuer of the server it's sending to, never a value from
  that server's metadata. agentkey can't check that when one key serves several servers, so it
  belongs in the API's contract and in every client library.
* A key registered with a single server is safe either way.
* Servers enforcing RFC 10070 alone don't protect a client that takes `aud` from metadata (row 2
  with `AS_STRICT`): the attacker publishes A's issuer instead of a token endpoint.
* Not modelled: time (`exp`), `typ`, the token response.

## Results: AAuth

The model has an identity in agentkey with a durable key, enrolled with an honest provider; the
honest AAuth module (enrollment, the two-key refresh, signed requests); honest providers and
resources, and ones run by the attacker. Resources accept agent tokens from any provider, as AAuth
allows. The identity's list of servers may include the attacker's. A takeover gets exactly what
the `aauth-durable` and `aauth-ephemeral` policies allow.

| Lemma | Statement | agentkey 0.5.0 | 0.6.0 |
|---|---|---|---|
| `tokens_bound_to_agentkey_keys` | Every agent token for the identity's agent is bound to a key agentkey made for it, which the attacker never learns | proved | proved |
| `durable_not_at_resources` | No resource accepts the durable key, with `hwk` or with a token | proved | proved |
| `servers_only` | Requests as the identity's agent are accepted only by its listed servers, even after takeover | proved | proved |
| `agent_authentication` | Without takeover, a resource accepts only requests the agent made for it; a malicious server on the list can't use what it receives elsewhere | proved | proved |
| `own_identity_only` | agentkey's ephemeral keys are accepted only as the identity's own agent | **attack** | proved |

**The attack** on 0.5.0: after a takeover, the attacker runs its own provider and mints a token
for an agent of its own whose `cnf` is one of agentkey's ephemeral keys (public keys are public).
The ephemeral key's policy checked only the token's `cnf`, so agentkey signed requests to the
identity's servers with it, and they were accepted as the attacker's agent, made with agentkey's
key. It doesn't let the attacker act as the identity, but it breaks the rule that agentkey's keys
speak only for the identity: a resource that ties anything to the key (a resource or auth token
bound to it, a reputation) can be confused. **Fix (0.6.0, flag `TOKEN_ISSUER`):** the token's
`iss` must be the identity's provider and its `sub` the identity's agent. A forged token with
those claims fails at the resource, which checks the provider's signature.

**Mutations.** Removing a policy check breaks the lemmas that rely on it, which shows the model
depends on the checks rather than proving the lemmas some other way:

* `WEAK_NAMING` (the durable key names any key): the attacker names its own key and gets a token
  bound to it; `tokens_bound_to_agentkey_keys` and `servers_only` fail.
* `WEAK_SERVERS` (the ephemeral key signs for any server): `servers_only` fails.

Not modelled: time (token and naming JWT lifetimes, the `created` window), replay within a
signature's window, `rekey`, and the three-party flow (resource and auth tokens).

## Running

Tamarin 1.12 and Maude 3.5.1, from their GitHub releases (no Homebrew needed):

```bash
./run.sh            # every variant of every model (about a minute); one line per variant
```
