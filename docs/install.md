# Installing agentkey

agentkey runs on macOS 13 or later (Apple silicon and Intel) and on Linux (x86-64 and ARM64). It
installs for your user only: no administrator rights, containers or developer tools.

- [Install](#install)
- [Running agentkeyd](#running-agentkeyd)
- [Upgrade](#upgrade)
- [Uninstall](#uninstall)
- [Verify a release](#verify-a-release)
- [Build from source](#build-from-source)

## Install

### With the install script

```bash
curl -fsSL https://raw.githubusercontent.com/shashimalcse/agentkey/main/install.sh | sh
```

The script downloads the latest release for your system, checks it against the release's
`SHA256SUMS`, and installs `agentkey` (and on macOS the Secure Enclave helper, `agentkey-se`) into
`~/.local/bin`. If that folder isn't on your `PATH`, it prints the line to add to your shell
profile.

| Option | Environment variable | |
|---|---|---|
| `--version X.Y.Z` | `AGENTKEY_VERSION` | Install a specific release |
| `--dir DIR` | `AGENTKEY_INSTALL_DIR` | Install somewhere other than `~/.local/bin` |
| `--uninstall` | | Remove agentkey (see [Uninstall](#uninstall)) |

To pass options, download the script first:

```bash
curl -fsSLO https://raw.githubusercontent.com/shashimalcse/agentkey/main/install.sh
sh install.sh --version 0.7.0
```

### With Homebrew

```bash
brew install shashimalcse/tap/agentkey
```

The formula installs the same release archives as the script.

### By hand

Download the archive for your system and `SHA256SUMS` from the
[releases page](https://github.com/shashimalcse/agentkey/releases), check the archive, and copy
the programs into a folder on your `PATH`. On macOS, keep `agentkey-se` in the same folder as
`agentkey`.

```bash
shasum -a 256 -c SHA256SUMS --ignore-missing
tar -xzf agentkey_0.7.0_darwin_arm64.tar.gz
cp agentkey_0.7.0_darwin_arm64/agentkey* ~/.local/bin/
```

Download with `curl` or `wget` rather than a browser: macOS marks files that browsers download,
and refuses to run the programs because they aren't notarized.

## Running agentkeyd

agentkeyd starts when it's first needed: agents and the CLI run `agentkey start`, which starts it
in the background with its log in `<data>/agentkeyd.log`. It keeps running until `agentkey stop`
or the computer restarts, and starts again the next time it's needed.

agentkey doesn't install a login item, launch agent or systemd service. Programs that register
themselves to start at login are what endpoint security tools look for in malware, and agentkeyd
doesn't need to run before something asks for it.

## Upgrade

Run the install script again, or `brew upgrade agentkey`. A running agentkeyd keeps the old
version until it restarts; the install script restarts it, and so does the next `agentkey start`
when it finds an older agentkeyd running. Identities, keys and client tokens are kept.

## Uninstall

```bash
sh install.sh --uninstall      # or: agentkey stop && brew uninstall agentkey
```

This stops agentkeyd and removes the programs. **Your identities and keys
are kept**, in `~/Library/Application Support/agentkey` on macOS and `~/.local/share/agentkey` on
Linux, so reinstalling picks them up again. To delete an identity and its keys, run
`agentkey retire ID` before uninstalling. Secure Enclave keys are destroyed when their identity is
retired; deleting the folder by hand also makes them unusable.

## Verify a release

Each archive is built by the [release workflow](../.github/workflows/release.yml) on GitHub
Actions, which records a signed [build attestation](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations).
With the [GitHub CLI](https://cli.github.com):

```bash
gh attestation verify agentkey_0.7.0_darwin_arm64.tar.gz --repo shashimalcse/agentkey
```

This confirms the archive was built from this repository by that workflow, and from which
commit.

The macOS programs have an ad-hoc signature, not an Apple Developer ID, and aren't notarized.
macOS runs them when they're installed with the script, Homebrew or `curl`, which don't mark
files as downloaded.

## Build from source

Requires Go 1.27 or later and, on macOS, the Swift compiler (Xcode or the Command Line Tools).

```bash
git clone https://github.com/shashimalcse/agentkey
cd agentkey
make install        # agentkey, and on macOS agentkey-se, into $(go env GOPATH)/bin
```

`go install github.com/shashimalcse/agentkey/cmd/agentkey@latest` installs the CLI alone, without
the Secure Enclave helper; keys are then stored in files.
