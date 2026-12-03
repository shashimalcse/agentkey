#!/bin/sh
# Proves every lemma of every model variant and prints one line per variant.
# Needs Tamarin 1.12 (tamarin-prover, or the `tamarin` wrapper in ~/.local/tamarin/bin) and Maude.
set -e
cd "$(dirname "$0")"
TAMARIN=${TAMARIN:-$(command -v tamarin || command -v tamarin-prover || echo "$HOME/.local/tamarin/bin/tamarin")}

run() { # model flags...
  model=$1; shift
  defs=""; for f in "$@"; do defs="$defs --defines=$f"; done
  out=$("$TAMARIN" --prove $defs --quit-on-warning "$model" 2>&1) || { echo "$out" | tail -20; exit 1; }
  printf '%-70s' "$(basename "$model" .spthy) ${*:-(none)}"
  echo "$out" | sed -n '/summary of summaries/,$p' | grep -E '(all-traces|exists-trace)' |
    sed -E 's/^ *([a-z_]+) \((all-traces|exists-trace)\): (verified|falsified).*/\1=\3/' | tr '\n' ' '
  echo
}

for allow in "" ALLOWLIST_ISSUER; do
  for agent in "" AGENT_ISSUER; do
    for as in "" AS_STRICT; do
      for keys in "" KEY_PER_AS; do
        run oauth_private_key_jwt.spthy $allow $agent $as $keys
      done
    done
  done
done

for flags in "" TOKEN_ISSUER WEAK_NAMING WEAK_SERVERS; do
  run aauth.spthy $flags
done
