# Security model

agentkey assumes the agent may be compromised: through a prompt injection, a malicious tool or
dependency, or a bug. It keeps the agent's keys out of the agent process and limits what they can
sign, so that a compromise is contained and ends when the agent is cleaned up.

## What agentkey protects against

| Threat | Protection |
|---|---|
| The agent copies its keys | Keys are held by agentkeyd, in the Secure Enclave or a 0600 file. No API returns a private key, and a Secure Enclave key can't leave the chip at all |
| A compromised agent signs arbitrary data | There is no "sign these bytes": each key has one purpose and a policy that checks every signature ([Architecture](architecture.md#purposes-and-policies)) |
| It gets the AAuth durable key to vouch for a key it holds | Naming JWTs are signed only for ephemeral keys agentkey generated for that identity |
| It signs requests to servers it shouldn't reach | Ephemeral keys sign only for the identity's listed servers, and only with its own agent token |
| It obtains long-lived credentials | Client assertions live at most 60 seconds by default, naming JWTs at most 10 minutes, DPoP proofs must be fresh |
| It uses an assertion at another authorization server | Assertions name a single issuer configured on the key (RFC 10070) |
| One agent uses another agent's keys | Client tokens are per identity; identities share nothing |
| Access must be withdrawn | `agentkey revoke` takes effect on the next call; `agentkey retire` deletes the identity |
| Investigating an incident | Every API call is logged with the client's name and process ID, including refusals |

## What it doesn't protect against

- **Other programs running as the same user.** A program that can read the client token file can
  call agentkey as that client, and a program that can read the identity folder can use a Secure
  Enclave handle or copy a file key. Keep token files private to the agent, and use separate OS
  users for isolation. Touch ID per signature (`--user-presence`) makes each use visible.
- **Misuse within the policy.** A compromised agent can still sign what the policy allows while it
  runs: requests to the identity's servers, assertions for its configured issuers. agentkey bounds
  the damage; it doesn't detect it.
- **Callers that choose the wrong server.** For OAuth, the caller picks which configured issuer to
  sign for. A caller that takes the audience from untrusted metadata can still be misled; see
  [OAuth](oauth.md#always-name-the-issuer-of-the-server-youre-calling).
- **A compromised agentkey or operating system.** agentkey is trusted, as is the account it runs
  under.
- **Lost devices.** A Secure Enclave key can't be backed up. Plan to enroll or register a new key.

## Recommendations

- Give each client only the scopes it needs: `aauth` or `oauth` rather than `keys`.
- Use one identity per agent, and the Secure Enclave store where available.
- List only the servers the agent needs; register OAuth keys only with the servers that use them.
- Avoid `raw` keys outside experiments.

## Formal verification

The signing policies are modelled in [Tamarin](../formal/README.md) against an attacker who
controls the network, runs its own servers and takes over the agent. The models prove the
properties above for AAuth and OAuth `private_key_jwt`, and found two issues, both fixed:

- **0.5.0:** OAuth assertions could carry a token endpoint as their audience, which allows audience
  injection when a key is shared between servers. Assertions are now issuer-only.
- **0.6.0:** an ephemeral AAuth key would sign with an agent token from another provider that named
  it. Tokens must now be the identity's own.

## Reporting a vulnerability

Please don't open a public issue. Report it privately through GitHub's
[security advisories](https://github.com/shashimalcse/agentkey/security/advisories/new) for this
repository.
