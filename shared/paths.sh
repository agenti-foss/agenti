#!/usr/bin/env bash
# paths.sh — where Agenti's files live (docs/packaging.md § Layout). Sourced by
# every bash script; shared/paths.py is the same table for Python, and
# test_paths.py keeps the two equal. Every value can be overridden from the
# environment (tests, a staging root); nothing else hard-codes these paths.
#
#   AGENTI_LIBDIR    the code, root-owned and read-only (/usr/lib/agenti)
#   AGENTI_RUNTIME   the bundled Python and its three environments
#   AGENTI_STATE     what must work while the vault is locked: the user
#                    database, authd's sessions, TLS
#   AGENTI_ROOT      the data root: secrets, instruction edits, built agents,
#                    the engagement, runs, teams, kept outputs. The vault's
#                    mount point when the vault is enabled.
#   AGENTI_ETC       settings (api.conf, vault.conf)
# shellcheck disable=SC2034  # a table: each script uses the names it needs
AGENTI_LIBDIR="${AGENTI_LIBDIR:-/usr/lib/agenti}"
AGENTI_RUNTIME="${AGENTI_RUNTIME:-/usr/lib/agenti-runtime}"
AGENTI_STATE="${AGENTI_STATE:-/var/lib/agenti}"
AGENTI_ROOT="${AGENTI_ROOT:-$AGENTI_STATE/data}"
AGENTI_ETC="${AGENTI_ETC:-/etc/agenti}"
AGENTI_BIN="${AGENTI_BIN:-/usr/bin/agenti}"
# The only program the web tier may run as root (api_bridge.py, no arguments).
API_BRIDGE="$AGENTI_LIBDIR/api_bridge.py"

AGENT_PYTHON="$AGENTI_RUNTIME/agent/bin/python3"
API_PYTHON="$AGENTI_RUNTIME/api/bin/python3"
AUTHD_PYTHON="$AGENTI_RUNTIME/authd/bin/python3"
AGENTI_SHIPPED_AGENTS="$AGENTI_LIBDIR/agents"
AGENTI_BUILT_AGENTS="$AGENTI_ROOT/shared/agents"
AGENTI_VAULT_CONF="$AGENTI_ETC/vault.conf"
AGENTI_API_CONF="$AGENTI_ETC/api.conf"
AGENTI_IAM_DB="${AGENTI_IAM_DB:-$AGENTI_STATE/iam.db}"
AGENTI_RUNTIME_DB="${AGENTI_RUNTIME_DB:-$AGENTI_STATE/authd/runtime.db}"
# The unlocked API keys: a root-only, in-memory folder (keystore.py).
AGENTI_KEYS_RUN="${AGENTI_KEYS_RUN:-/run/agenti-keys}"
# The local relay IP-scoped runs reach Anthropic through (egress_relay.py).
AGENTI_RELAY_ADDR="${AGENTI_RELAY_ADDR:-127.0.0.1:8429}"
# The ONE service account every agent runs as. A literal, never taken from
# the environment: it reaches unit files and chown.
SVC_USER="agenti-run"

# The plain status lines the root scripts (configure.sh, vault.sh, deploy.sh)
# print. A script that defines its own (the CLI's are coloured) keeps it.
declare -F ok >/dev/null || ok() { printf '  [ OK ] %s\n' "$*"; }
declare -F warn >/dev/null || warn() { printf '  [WARN] %s\n' "$*"; }
declare -F die >/dev/null || die() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

# The key store (keystore.py, beside this table) and the Python its crypto
# needs: the bundled runtime's, which carries the cryptography package.
AGENTI_KEYSTORE_PY="$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/keystore.py"
AGENTI_KS_PY="$AUTHD_PYTHON"; [[ -x "$AGENTI_KS_PY" ]] || AGENTI_KS_PY=python3
agenti_keystore() { "$AGENTI_KS_PY" "$AGENTI_KEYSTORE_PY" "$@"; }

# agenti_json_field <key>: one field of the JSON on stdin; nothing when the
# field is missing or null, or the input is not JSON.
agenti_json_field() {
    python3 -c 'import json,sys
try: v = json.load(sys.stdin).get(sys.argv[1])
except Exception: v = None
print("" if v is None else v)' "$1" 2>/dev/null
}

# agenti_json_fields <key[.sub]>...: several fields of the JSON on stdin, one
# per line, in the order asked (a dotted key reaches into objects); an empty
# line for one that is missing or null, nothing at all when the input is not
# JSON. Read them with: mapfile -t f < <(... | agenti_json_fields a b.c)
agenti_json_fields() {
    python3 -c 'import json,sys
try: d = json.load(sys.stdin)
except Exception: sys.exit(0)
for key in sys.argv[1:]:
    v = d
    for part in key.split("."):
        v = v.get(part) if isinstance(v, dict) else None
    print("" if v is None else v)' "$@" 2>/dev/null
}

# agenti_read_new_passphrase <what>: prompt twice, silently, on the terminal;
# prints the passphrase, or fails (status 1) when the two differ. The
# keystore/vault itself enforces the minimum length.
agenti_read_new_passphrase() {
    local a b
    read -rs -p "New $1 (12+ characters): " a; echo >&2
    read -rs -p "Type it again: " b; echo >&2
    [[ "$a" == "$b" ]] || { echo "the two passphrases are not the same — nothing was changed" >&2; return 1; }
    printf '%s' "$a"
}

# agenti_master_dir <agent>: the one copy of an agent's code. A shipped agent
# (the package's) wins over one built in Settings; the builder refuses a name
# a shipped agent already has, so both existing is never expected.
agenti_master_dir() {
    if [[ -d "$AGENTI_SHIPPED_AGENTS/$1" ]]; then printf '%s/%s' "$AGENTI_SHIPPED_AGENTS" "$1"
    else printf '%s/%s' "$AGENTI_BUILT_AGENTS" "$1"; fi
}

# agenti_installed_agents: every agent installed, one name per line: shipped
# with the package or built in Settings. A real master copy has its own
# <name>-agent.py, which keeps a stray or half-removed folder out of the list.
agenti_installed_agents() {
    local d n
    for d in "$AGENTI_SHIPPED_AGENTS"/*/ "$AGENTI_BUILT_AGENTS"/*/; do
        [[ -d "$d" ]] || continue
        n=${d%/}; n=${n##*/}
        [[ -f "$d/$n-agent.py" ]] || continue
        printf '%s\n' "$n"
    done | sort -u
}

# The agents whose runs may ask for a packet capture (capture_helper.py).
PACKET_CAPTURE_AGENTS="trafficmon"
AGENTI_CAPTURE_DIR="${AGENTI_CAPTURE_DIR:-/run/agenti-capture}"

# agenti_vault_conf <KEY>: a value from vault.conf (its first KEY= line).
# Ends every web session; prints how many. Whenever the GUI's port is let go
# (stop, disable, a re-bind), no session may wait for whatever takes it
# (audit run 3, N05). Fails if runtime.db could not be changed.
agenti_signout_everyone() {
    python3 -c 'import iam; rt = iam.open_runtime(); print(iam.revoke_all_sessions(rt)); rt.close()' 2>/dev/null
}

agenti_vault_conf() { sed -n "s/^$1=//p" "$AGENTI_VAULT_CONF" | sed -n 1p; }
# agenti_vault_enabled: true when `agenti vault enable` has been run. The data
# root is then an encrypted container's mount point, and nothing that needs
# data may run while it is not mounted.
agenti_vault_enabled() { [[ -f "$AGENTI_VAULT_CONF" ]]; }
AGENTI_VAULT_MOVING="${AGENTI_VAULT_MOVING:-/run/agenti-vault.moving}"
# agenti_data_ready: the data root can be used now (no vault, or it is unlocked).
agenti_data_ready() {
    # While `vault enable|disable` copies the data, nothing may write it: a
    # write made then was lost (audit run 3, F69).
    [[ -e "$AGENTI_VAULT_MOVING" ]] && return 1
    if agenti_vault_enabled; then mountpoint -q "$AGENTI_ROOT" 2>/dev/null || return 1
    else [[ -d "$AGENTI_ROOT" ]]; fi
}
# The append-only files of the data tree (team channels, runs' audit logs):
# a copy (cp -a) drops the attribute, so it is set again on the copy (N14).
agenti_reapply_append_only() {    # <data root>
    find "$1" -xdev \( -path '*/teams/*.d/*.jsonl' -o -path '*/teams/*.channel.jsonl' \
        -o -path '*/instances/*/audit.log' \) -type f ! -type l -exec chattr +a {} + 2>/dev/null || true
}
