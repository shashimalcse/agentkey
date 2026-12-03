# agentkey

Keys for AI agents, held outside the agent. agentkey is a small per-user service that holds an
agent's private keys and signs on its behalf, under a policy fixed by what each key is for.

This package runs the prebuilt agentkey for macOS 13+ and Linux (x64, ARM64). It has no
dependencies and doesn't need Go, Swift or developer tools.

```bash
npx @shashimalcse/agentkey start
```

For a permanent `agentkey` command:

```bash
npm install -g @shashimalcse/agentkey
agentkey start
```

The first run copies the programs to `bin/<version>` in agentkey's data folder, so agentkeyd
never runs from npm's cache. See [Installing agentkey](https://github.com/shashimalcse/agentkey/blob/main/docs/install.md)
and the [documentation](https://github.com/shashimalcse/agentkey#documentation).

## License

[MIT](https://github.com/shashimalcse/agentkey/blob/main/LICENSE)
