# CLI reference

```
agentkey <command> [arguments] [flags]
```

`ID` is an identity name, `NAME` or `KEY` a key name. The CLI edits the identity's files directly;
a running agentkeyd picks up changes on its next request.

## Service

| Command | Description |
|---|---|
| `agentkey serve` | Run agentkeyd in the foreground |
| `agentkey start` | Run agentkeyd in the background; log in `<data>/agentkeyd.log`. Restarts a running agentkeyd that is older than this `agentkey` |
| `agentkey stop` | Stop agentkeyd |
| `agentkey status [ID] [--json]` | The service, and each identity's agent, provider, token expiry, servers, keys and clients |
| `agentkey version` | Print the version |

## Identities and keys

| Command | Description |
|---|---|
| `agentkey identity create ID` | Create an empty identity |
| `agentkey identity list` | List identities |
| `agentkey identity show ID` | Show an identity's settings |
| `agentkey key create ID NAME --purpose P [flags]` | Create a key; creates the identity if needed. Purposes: `oauth-client`, `dpop`, `raw` (AAuth keys are created by `aauth enroll`) |
| `agentkey key list ID` | List an identity's keys |
| `agentkey key delete ID NAME` | Delete a key. A Secure Enclave key can't be recovered |
| `agentkey retire ID [--yes]` | Delete an identity and all its keys |

Flags for creating keys (`key create`, `aauth enroll`, `aauth rekey`):

| Flag | Description |
|---|---|
| `--store auto\|secure-enclave\|file` | Where the key is created. `auto` (default) uses the Secure Enclave when available |
| `--alg ES256\|Ed25519` | Algorithm. The Secure Enclave supports ES256 only. File default: ES256 for `oauth-client` and `dpop`, Ed25519 otherwise |
| `--user-presence` | Secure Enclave: ask for Touch ID on every signature |

Flags for `key create` by purpose:

| Purpose | Flags |
|---|---|
| `oauth-client` | `--client-id ID` (required), `--issuer URL` (required, repeatable), `--max-lifetime D` (default `5m`) |
| `dpop` | `--origin scheme://host[:port]` (required, repeatable) |

## Clients

| Command | Description |
|---|---|
| `agentkey grant ID --client NAME [--scope S]... [--out FILE]` | Issue a client token. Scopes: `aauth` (default), `oauth`, `keys`, `dpop`. `--out` writes it to a 0600 file instead of printing it |
| `agentkey revoke ID --client NAME` | Remove a client; effective immediately |

## AAuth

| Command | Description |
|---|---|
| `agentkey aauth enroll ID --provider URL --code CODE [--name NAME]` | Create the durable key and enroll it. `--name` is the agent name (default: the identity's) |
| `agentkey aauth servers ID [list\|add\|remove\|set] [URL...]` | Show or change the servers the identity may sign requests for |
| `agentkey aauth rekey ID --code CODE [--name NAME]` | Enroll a new durable key under the same agent name (or `--name`), switch to it and delete the old one |
| `agentkey aauth import ID DIR` | Take over an enrolled identity from a folder with `durable.key` and `enrollment.json` |

## OAuth

| Command | Description |
|---|---|
| `agentkey oauth assertion ID [--key K] [--issuer I] [--json]` | Print a signed client assertion. `--key` and `--issuer` may be left out when there is only one |
| `agentkey oauth jwks ID [--key K]` | Print the public JWK Set of the identity's `oauth-client` keys |
| `agentkey oauth set ID KEY [--client-id ID] [--issuer I]... [--max-lifetime D]` | Change a key's settings. `--issuer` replaces the list |

## Environment

| Variable | Description |
|---|---|
| `AGENTKEY_HOME` | Data directory (default: `~/Library/Application Support/agentkey`, `$XDG_DATA_HOME/agentkey` or `%LOCALAPPDATA%\agentkey`) |
| `AGENTKEY_SE` | Path to the `agentkey-se` helper |
