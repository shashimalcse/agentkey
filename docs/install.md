# Installing agentkey

agentkey runs on macOS 13 or later (Apple silicon and Intel) and on Linux (x86-64 and ARM64). It
installs for your user only: no administrator rights, containers or developer tools.

The npm package and the install script install the same programs, from the same release. Use one
of them.

- [Install](#install)
- [Running agentkeyd](#running-agentkeyd)
- [Upgrade](#upgrade)
- [Uninstall](#uninstall)
- [Verify a release](#verify-a-release)
- [Build from source](#build-from-source)

## Install

### With npm

With Node.js 18 or later, run agentkey without installing it:

```bash
npx @shashimalcse/agentkey start
npx @shashimalcse/agentkey status
```

or install it for a permanent `agentkey` command:

```bash
npm install -g @shashimalcse/agentkey
agentkey start
```

The package has no dependencies. It contains the programs for every supported system and a small
launcher that runs the one for yours. On its first run, the launcher copies the programs to
`<data>/bin/<version>/`, in agentkey's data folder (see [Uninstall](#uninstall) for where that
is), and runs them from there. agentkeyd keeps running in the background after `agentkey start`
returns, and npm can delete its cache, or the global package on an upgrade, at any time; the copy
keeps agentkeyd's program, and the Secure Enclave helper next to it, in place while it runs. Each
later run checks the copy against the package and copies again only if they differ, and removes
the folders of other versions unless agentkeyd is running from one.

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

With npm, run `npm update -g @shashimalcse/agentkey`, or with `npx`, ask for the newer version
(`npx @shashimalcse/agentkey@latest start`). With the install script, run it again.

A running agentkeyd keeps the old version until it restarts; the install script restarts it, and
so does the next `agentkey start` when it finds an older agentkeyd running. Identities, keys and
client tokens are kept.

## Uninstall

Installed with npm:

```bash
agentkey stop
npm uninstall -g @shashimalcse/agentkey
rm -rf ~/.local/share/agentkey/bin                       # Linux
rm -rf ~/"Library/Application Support/agentkey/bin"      # macOS
```

`<data>/bin` holds only the launcher's copies of the programs. With `npx`, run
`npx @shashimalcse/agentkey stop` and remove `<data>/bin`.

Installed with the install script:

```bash
sh install.sh --uninstall
```

This stops agentkeyd and removes the programs.

**Your identities and keys are kept** in agentkey's data folder, `<data>`:
`~/Library/Application Support/agentkey` on macOS and `$XDG_DATA_HOME/agentkey`, else
`~/.local/share/agentkey`, on Linux (or `AGENTKEY_HOME` if you set it). Reinstalling picks them up
again. To delete an identity and its keys, run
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
macOS runs them when they're installed with npm, the script or `curl`, which don't mark files as
downloaded.

The npm package is published by the same workflow, with an
[npm provenance statement](https://docs.npmjs.com/generating-provenance-statements) that links it
to the workflow run and commit; `npm audit signatures` checks it. Its programs are the ones in the
release archives.

## Build from source

Requires Go 1.27 or later and, on macOS, the Swift compiler (Xcode or the Command Line Tools).

```bash
git clone https://github.com/shashimalcse/agentkey
cd agentkey
make install        # agentkey, and on macOS agentkey-se, into $(go env GOPATH)/bin
```

`go install github.com/shashimalcse/agentkey/cmd/agentkey@latest` installs the CLI alone, without
the Secure Enclave helper; keys are then stored in files.
