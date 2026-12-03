# Formal verification

agentkey's security rests on its signing policies: what each key may sign, even for a compromised
caller. This directory models those policies, together with the protocols they serve, in the
[Tamarin prover](https://tamarin-prover.com), and proves the properties agentkey claims for any
number of agents, keys, servers and sessions. When a property doesn't hold, Tamarin produces the
attack.

The models have found two issues in agentkey, both fixed (see the [changelog](../CHANGELOG.md)):
audience injection with OAuth token-endpoint audiences (0.5.0), and agent tokens from other
providers accepted by AAuth ephemeral keys (0.6.0).

- [Quick start](#quick-start)
- [Threat model](#threat-model)
- [Properties](#properties)
- [OAuth `private_key_jwt`](#oauth-private_key_jwt)
- [AAuth](#aauth)
- [Limitations](#limitations)
- [Writing and changing models](#writing-and-changing-models)

## Quick start

Install Tamarin 1.12 and Maude 3.5 (see [Installing Tamarin](#installing-tamarin)), then:

```bash
./run.sh
```

This proves every lemma of every model variant, in about a minute, and prints one line per
variant:

```
aauth TOKEN_ISSUER    executable=verified ... own_identity_only=verified
```

## Threat model

- **Network.** The attacker controls it (Dolev-Yao): it reads, replays, drops and forges any
  message it can construct. TLS to an honest server is a secure channel.
- **Servers.** The attacker runs its own authorization servers, agent providers and resources,
  with any metadata, and agents may register with them or list them.
- **Agent takeover.** The attacker can take over the agent process. It then calls agentkey with the
  agent's client token, as often as it likes, and gets exactly what the policies allow. These
  calls are modelled as oracle rules that mirror `internal/policy`.
- **Keys.** Private keys don't leak, as with the Secure Enclave. Each model includes a reveal rule
  to show which properties a leaked key breaks.
- **Cryptography** is perfect: no signature without the private key.

## Properties

| | Property | Model | Status |
|---|---|---|---|
| G1 | **Bounded signing.** A caller gets only signatures its key's policy allows | both | Proved, by modelling takeover as the policy |
| G2 | **OAuth client authentication.** A server accepts an assertion for a client only if that client's agent made it for that server, unless the agent was taken over | OAuth | Proved |
| G3 | **OAuth audience scope.** Assertions are never forged, and an audience configured for one server works only at that server, even after takeover | OAuth | Proved |
| G4 | **AAuth agent identity.** A taken-over agent can't get a token for a key it holds, use the durable key on resources, sign for servers outside its list, or sign as another agent | AAuth | Proved |
| G5 | **No cross-protocol use.** A signature made under one purpose is never accepted by another protocol | — | Planned |
| G6 | **Revocation.** After `revoke` or `retire`, a client token gets no new signatures | — | Planned, better suited to TLA+ |
| G7 | **Recovery.** What a taken-over agent obtained expires within a known time | — | Out of scope (time); covered by policy tests |

## OAuth `private_key_jwt`

[`oauth_private_key_jwt.spthy`](oauth_private_key_jwt.spthy) models client authentication with
signed assertions (RFC 7523) and the audience injection attack class (Hosseyni, Küsters and
Würtele, [ePrint 2025/629](https://eprint.iacr.org/2025/629)) that RFC 10070 addresses.

**Parties.** An agent whose `oauth-client` key is in agentkey; honest authorization servers with
authentic metadata; servers run by the attacker. When a key is registered with a server, agentkey
adds an audience for that server to the key's allowlist, and signs only audiences on it.

**Variants.** Four flags each switch one design choice, so the model shows which choices the
security depends on:

| Flag | With the flag | Without it |
|---|---|---|
| `ALLOWLIST_ISSUER` | agentkey's allowlist holds each server's issuer identifier | the token endpoint value from each server's metadata |
| `AGENT_ISSUER` | the caller asks for the issuer of the server it's sending to | that server's token endpoint value |
| `AS_STRICT` | servers accept only their issuer as `aud` (RFC 10070) | also their token endpoint URL |
| `KEY_PER_AS` | each key is registered with one server | a key may be shared, as with Client ID Metadata Documents |

**Lemmas.**

| Lemma | Property |
|---|---|
| `client_authentication` | G2 |
| `no_forgery` | G3: every accepted assertion was signed by agentkey |
| `audience_scope` | G3: an accepted assertion carries the audience configured for the server that accepted it |
| `executable`, `takeover_executable` | Sanity: the honest flow and the takeover flow can both succeed |

**Results.** Server strictness changes nothing; what matters is what agentkey allows and what the
caller asks for:

| Allowlist | Caller asks for | Keys | `client_authentication` | `audience_scope` |
|---|---|---|---|---|
| token endpoints | token endpoint | shared | attack | attack |
| token endpoints | issuer | shared | holds | attack |
| issuers | token endpoint | shared | attack | holds |
| issuers | issuer | shared | **holds** | **holds** |
| any | any | one per server | holds | holds |

agentkey uses the fourth row since 0.5.0. Its allowlist of issuers gives G3 on its own. G2 also
needs the caller to name the issuer of the server it's talking to, which agentkey can't check when
a key is shared; it's part of the [API contract](../docs/oauth.md#always-name-the-issuer-of-the-server-youre-calling).
`no_forgery` holds in every variant.

**The attack.** A key is registered with honest server A and attacker server M. M publishes A's
issuer as its token endpoint. The agent, talking to M, asks for an assertion with that audience;
it's on the allowlist, so agentkey signs it, and M replays it at A. Tamarin finds this trace for
the first three rows.

## AAuth

[`aauth.spthy`](aauth.spthy) models AAuth agent identity (draft-hardt-oauth-aauth-protocol-11,
draft-hardt-aauth-bootstrap-02): enrollment of the durable key, the two-key token refresh with a
naming JWT, and signed requests.

**Parties.** An identity in agentkey enrolled with an honest provider; the AAuth module; honest
providers and resources, and ones run by the attacker. Resources accept agent tokens from any
provider, as AAuth allows, and the identity's server list may include the attacker's server.

**Variants.**

| Flag | Effect |
|---|---|
| (none) | agentkey 0.5.0: an ephemeral key signs with any token bound to it |
| `TOKEN_ISSUER` | agentkey 0.6.0: the token must also be from the identity's provider, for its agent |
| `WEAK_NAMING` | Mutation: the durable key names any key, not only ones agentkey holds |
| `WEAK_SERVERS` | Mutation: ephemeral keys sign for any server |

The mutations remove one policy check each. That the lemmas relying on it then fail shows the
proofs depend on agentkey's checks, not on a modelling shortcut.

**Lemmas and results.**

| Lemma | Property | 0.5.0 | 0.6.0 | `WEAK_NAMING` | `WEAK_SERVERS` |
|---|---|---|---|---|---|
| `tokens_bound_to_agentkey_keys` | Every agent token for the identity is bound to a key agentkey made for it | holds | holds | attack | holds |
| `durable_not_at_resources` | No resource accepts the durable key | holds | holds | holds | holds |
| `servers_only` | Requests as the identity are accepted only by its listed servers | holds | holds | attack | attack |
| `agent_authentication` | Without takeover, a resource accepts only requests the agent made for it | holds | holds | holds | holds |
| `own_identity_only` | agentkey's ephemeral keys are accepted only as the identity's agent | attack | **holds** | attack | attack |

**The attack on 0.5.0.** After a takeover, the attacker runs its own provider and mints a token for
an agent of its own, bound to one of agentkey's ephemeral keys. The policy checked only the token's
`cnf`, so agentkey signed requests with it, and resources accepted them as the attacker's agent.
Since 0.6.0 the token's `iss` and `sub` must be the identity's provider and agent; a forged token
with those claims fails at the resource.

## Limitations

The models are symbolic and abstract away:

- **Time:** token, assertion and naming JWT lifetimes; signature freshness windows.
- **Replay** within a signature's validity window, and the server-side `jti` cache beyond a
  single-use rule.
- **Message details** such as `typ`, encodings and exact covered components; HTTP signatures are
  modelled as signatures over method, authority, path, `Signature-Key` and body.
- **Out of the models so far:** `rekey`, revocation, the AAuth three-party flow (resource and auth
  tokens), and DPoP.

## Writing and changing models

- **Mirror the policy.** The takeover rules (`Oracle_*`) must allow exactly what `internal/policy`
  allows. When a policy changes, change its oracle rule, or the restriction that encodes it, in
  the same pull request.
- **Keep sanity lemmas.** Each model has `exists-trace` lemmas showing that the honest flow and the
  takeover flow can succeed; without them, a property can hold vacuously.
- **Add a mutation** for each new policy check, to show the proofs depend on it.
- **Variants** are `#ifdef` flags. Tamarin doesn't support nested `#ifdef`, so express checks
  that vary as restrictions on an action fact (see `policy_servers` in `aauth.spthy`).

To explore a model interactively, run `tamarin-prover interactive .` here and open
<http://127.0.0.1:3001>. To prove one lemma of one variant:

```bash
tamarin-prover --prove=own_identity_only --defines=TOKEN_ISSUER aauth.spthy
```

### Installing Tamarin

With Homebrew: `brew install tamarin-prover/tap/tamarin-prover`.

Without it, download `tamarin-prover-1.12.0.arm64_tahoe.bottle.tar.gz` (macOS, Apple silicon) or
the Linux build from the [Tamarin releases](https://github.com/tamarin-prover/tamarin-prover/releases),
and Maude 3.5.1 from the [Maude releases](https://github.com/maude-lang/Maude/releases). Unpack
both, put `tamarin-prover` and `maude` on your `PATH`, and set `MAUDE_LIB` to the folder holding
`prelude.maude`. `tamarin-prover test` checks the installation.

`run.sh` uses `tamarin` or `tamarin-prover` from `PATH`, or the program named by `$TAMARIN`.
