#!/usr/bin/env bash
#
# vault.sh — the OPTIONAL encrypted container for Agenti's data.
#
#   Off by default: the data lives in a plain folder, the data root
#   (/var/lib/agenti/data, see paths.sh). `enable` moves it into a LUKS2
#   container file mounted at that same path; from then on the data is
#   ciphertext whenever the vault is locked, and nothing that needs data runs
#   until someone unlocks it. Code, the user database, sessions and TLS are
#   never inside: sign-in keeps working, and can say "the vault is locked".
#
# WHO WANTS IT: a drop box on a client's network, or any machine without the
# operating system's full-disk encryption (Kali's installer offers that, and it
# is the better choice where you can have it).
#
# THREAT MODEL — be honest about what this does and does not do:
#   PROTECTS against: the machine stolen or seized while powered off or locked.
#                     Reports, scan data and API keys are unrecoverable without
#                     the passphrase.
#   Does NOT protect:  a running, unlocked machine (root and the service account
#                     can read the data until lock or power-off), or anyone who
#                     can change the code or the OS while it is off (the code is
#                     outside the vault; full-disk encryption covers that).
#   No keyfile on disk, by design: the passphrase lives in your head.
#
# LIFECYCLE (vault enabled)
#   boot            -> locked: the data root is an EMPTY, IMMUTABLE folder
#                      (chattr +i), so nothing can write data to the bare disk.
#   vault unlock    -> passphrase prompt, mounts. Agents can run.
#   vault lock      -> unmounts and closes. Or pull the power.
#
# Usage (normally through `sudo agenti vault <verb>`):
#   vault.sh status
#   vault.sh enable [--size 8G]     create the container and move the data in
#   vault.sh disable                move the data back out (asks first)
#   vault.sh unlock | lock
#   vault.sh passphrase             change it (the data is not touched)
#
# At the terminal it NEVER handles the passphrase itself: cryptsetup prompts for
# it. From the browser (enable, unlock) it arrives on stdin and goes straight to
# cryptsetup's stdin.
set -euo pipefail

HERE="$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")"
# Root-run Python below must never import from the caller's folder (audit
# run 1 F14, run 2 for the scripts that are entry points of their own):
# PYTHONSAFEPATH drops it, and the code folder is named instead.
export PYTHONSAFEPATH=1
export PYTHONPATH="$HERE"
# shellcheck source=paths.sh
source "$HERE/paths.sh"
CONFIGURE="$HERE/configure.sh"
DATA="$AGENTI_ROOT"
SIZE="8G"
MAPPER="agenti_vault"
IMG="$AGENTI_STATE/vault.img"
# An enabled vault records where its container is; that file IS the switch.
if [[ -f "$AGENTI_VAULT_CONF" ]]; then
    IMG=$(agenti_vault_conf IMAGE)
    MAPPER=$(agenti_vault_conf MAPPER)
    [[ -n "$IMG" && -n "$MAPPER" ]] || { printf '\nERROR: %s is damaged (needs IMAGE= and MAPPER= lines).\n' "$AGENTI_VAULT_CONF" >&2; exit 1; }
fi
DEV="/dev/mapper/$MAPPER"
# The API keys' encryption (keystore.py) follows the vault: a vault seal opens
# and closes with it, so one unlock opens both.
# (agenti_keystore and agenti_json_field come from paths.sh.)

# (ok, warn and die come from paths.sh too.)

usage() {
    cat <<EOF
usage: sudo agenti vault <status | enable [--size 8G] | disable | unlock | lock | passphrase>

The vault is optional and off by default. Turned on, the data folder
($DATA) becomes an encrypted container you unlock after every boot.
EOF
}

case "${1:-status}" in -h|--help|help) usage; exit 0 ;; esac
[[ $EUID -eq 0 ]] || die "must run as root. Try: sudo agenti vault ${1:-status}"

is_open()    { [[ -e "$DEV" ]]; }
is_mounted() { findmnt -rn --target "$DATA" -o SOURCE 2>/dev/null | grep -qx "$DEV"; }
need_cryptsetup() {
    command -v cryptsetup >/dev/null || die "cryptsetup is not installed. Install it:  sudo apt install cryptsetup"
}
# Nothing may hold files open in the data root while it moves.
no_active_runs() {
    local active
    active=$(systemctl list-units --type=service --state=active --plain --no-legend 'agenti-*-instance@*' 2>/dev/null \
             | awk '{print $1}' || true)
    [[ -z "$active" ]] || die "agent runs are still going, so the data cannot move:
$active
stop them first:  sudo systemctl stop 'agenti-*-instance@*'"
}
# Same relative paths on both sides (lost+found aside: a fresh ext4 has one).
# _tree_manifest <dir>: every entry under <dir> (lost+found aside) with its
# type, mode, owner and link target, then every regular file's SHA-256.
_tree_manifest() {
    ( cd "$1" || exit 1
      find . -mindepth 1 -path ./lost+found -prune -o -printf '%y %m %U:%G %p -> %l\n' | LC_ALL=C sort
      find . -mindepth 1 -path ./lost+found -prune -o -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum )
}
# same_tree <a> <b>: the two trees hold the same files with the same contents,
# types, modes and owners. The caller deletes the original only after this.
same_tree() {
    local a b rc=0
    a=$(mktemp); b=$(mktemp)
    _tree_manifest "$1" > "$a" || rc=1
    _tree_manifest "$2" > "$b" || rc=1
    if (( rc )) || ! cmp -s "$a" "$b"; then
        echo "  differences (< in $1, > in $2):" >&2
        diff "$a" "$b" | sed -n 1,20p >&2 || true
        rc=1
    fi
    rm -f "$a" "$b"
    return $rc
}
rerender_units() {
    if [[ -x "$CONFIGURE" ]]; then
        "$CONFIGURE" units >/dev/null && ok "every agent's run unit re-rendered for the new vault setting" \
            || warn "could not re-render the run units — fix with:  sudo dpkg-reconfigure agenti"
    else
        warn "$CONFIGURE is missing — re-render the run units:  sudo dpkg-reconfigure agenti"
    fi
}
provision_data() {
    [[ -x "$CONFIGURE" ]] && "$CONFIGURE" data >/dev/null 2>&1 \
        || warn "could not check the data folders — fix with:  sudo dpkg-reconfigure agenti"
}


# ---------------------------------------------------------------------------
# A power cut runs no trap: say what an interrupted disable left.
plain_copy_left() {
    [[ ! -e "$AGENTI_STATE/data.plain" ]] || warn "an UNENCRYPTED copy of the data from an interrupted 'vault disable' is at $AGENTI_STATE/data.plain — delete it:
              sudo chattr -R -a $AGENTI_STATE/data.plain && sudo rm -rf $AGENTI_STATE/data.plain"
}
cmd_status() {
    echo "vault status:"
    if ! agenti_vault_enabled; then
        ok "vault       OFF — data is a plain folder at $DATA"
        echo "              (turn it on:  sudo agenti vault enable;  better where possible: full-disk encryption)"
        return 0
    fi
    if [[ -f "$IMG" ]]; then
        ok "container   $IMG ($(du -h "$IMG" | cut -f1) on disk, $(stat -c '%a %U:%G' "$IMG"))"
    else
        warn "container   $IMG is MISSING but the vault is enabled ($AGENTI_VAULT_CONF) — nothing can run"
        return 0
    fi
    plain_copy_left
    if is_open; then ok "LUKS        OPEN   ($DEV)"; else echo "  [LOCK] LUKS        CLOSED"; fi
    if is_mounted; then
        ok "mount       $DATA <- $DEV"
        [[ -d "$DATA/org" ]] && ok "data        $DATA/org present" \
                            || warn "data        $DATA/org missing — recreate:  sudo dpkg-reconfigure agenti"
    else
        echo "  [LOCK] mount       $DATA not mounted (nothing that needs data can run — correct while locked)"
    fi
}


# ---------------------------------------------------------------------------
# enable: plain data -> a new container, verified copy, then the plain copy is
# deleted (operator decision 2026-10-21: a kept copy left the API key readable
# on the bare disk). Any failure before that leaves the plain data exactly as
# it was.
_E_MADE_IMG=0 _E_STAGING="" _E_MOVED=0 _E_DONE=0
_enable_rollback() {
    rm -f "$AGENTI_VAULT_MOVING"     # writers may go on with the untouched original
    [[ $_E_DONE -eq 1 ]] && return 0
    echo >&2; warn "enable did not complete — rolling back"
    if [[ -n "$_E_STAGING" ]] && mountpoint -q "$_E_STAGING" 2>/dev/null; then umount "$_E_STAGING" || true; fi
    [[ -n "$_E_STAGING" && -d "$_E_STAGING" ]] && rmdir "$_E_STAGING" 2>/dev/null || true
    if is_mounted; then umount "$DATA" || true; fi
    if [[ $_E_MOVED -eq 1 && -d "$DATA.pre-vault" ]]; then
        chattr -i "$DATA" 2>/dev/null || true
        rmdir "$DATA" 2>/dev/null || true
        mv "${DATA:?}.pre-vault" "$DATA" && warn "plain data restored to $DATA"
    fi
    if is_open; then cryptsetup close "$MAPPER" 2>/dev/null || true; fi
    rm -f "$AGENTI_VAULT_CONF"
    if [[ $_E_MADE_IMG -eq 1 && -f "$IMG" ]]; then rm -f "${IMG:?}" && warn "removed the partial container"; fi
    warn "rollback complete — nothing was lost; safe to re-run"
}

# A command that began just before the move could still write after its files
# were compared: anything changed since the marker was set stops the move.
nothing_written() {
    [[ -z "$(find "$DATA" -cnewer "$AGENTI_VAULT_MOVING" -print -quit 2>/dev/null)" ]] && ( no_active_runs ) >/dev/null 2>&1
}

cmd_enable() {
    # --passphrase-stdin --yes: the GUI's path (decision 6, audit run 1), reached
    # only through `agenti vault enable --grant` after an admin re-authenticated.
    # The passphrase is one line on stdin, held in this shell's memory, handed to
    # cryptsetup on its stdin (printf is a shell builtin: never on any command
    # line) and stored nowhere.
    local from_stdin=0 assume_yes=0 pp=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --size)   [[ $# -ge 2 ]] || die "--size needs a value, e.g. --size 16G"; SIZE="$2"; shift 2 ;;
            --size=*) SIZE="${1#*=}"; shift ;;
            --passphrase-stdin) from_stdin=1; shift ;;
            --yes) assume_yes=1; shift ;;
            *) die "unknown option for enable: $1 (usage: sudo agenti vault enable [--size 8G])" ;;
        esac
    done
    [[ "$SIZE" =~ ^[1-9][0-9]*G$ ]] || die "--size must be a whole number of gigabytes, like 8G (got '$SIZE')"
    agenti_vault_enabled && die "the vault is already enabled ($AGENTI_VAULT_CONF). Status:  sudo agenti vault status"
    need_cryptsetup
    [[ -d "$DATA" ]] || die "$DATA does not exist. Recreate it first:  sudo dpkg-reconfigure agenti"
    [[ -e "$IMG" ]] && die "$IMG already exists (an old container?). Move or delete it first."
    [[ -e "$DATA.pre-vault" ]] && die "$DATA.pre-vault exists from an earlier attempt. Check it, then remove or restore it."
    no_active_runs
    [[ "$(agenti_keystore status 2>/dev/null | agenti_json_field state)" != locked ]] \
        || die "the API keys are locked; unlock them first (sudo agenti keys unlock) so they can move into the vault"
    local need avail
    need=$(du -sk "$DATA" | cut -f1)
    avail=$(df -Pk "$(dirname "$IMG")" | awk 'NR==2 {print $4}')
    (( avail > ${SIZE%G} * 1048576 + need )) || die "not enough free disk for a $SIZE container plus a copy of the data ($((need / 1024)) MB) in $(dirname "$IMG")."
    (( need < ${SIZE%G} * 1048576 * 9 / 10 )) || die "the data ($((need / 1024)) MB) would not fit comfortably in $SIZE. Choose a bigger --size."

    if [[ $from_stdin -eq 1 ]]; then
        IFS= read -r pp || true
        [[ ${#pp} -ge 12 ]] || die "the passphrase must be at least 12 characters"
        [[ ${#pp} -le 512 ]] || die "the passphrase must be 512 characters or fewer"
    fi
    cat <<EOF
This turns the vault on:
  - a $SIZE encrypted container is created at $IMG
  - everything in $DATA ($((need / 1024)) MB) is copied in and checked
  - from then on, after EVERY boot, someone must run:  sudo agenti vault unlock
    (until then nobody can start an agent or read a report; sign-in still works)

You will choose a passphrase. THERE IS NO RECOVERY IF YOU FORGET IT.
EOF
    # A key passphrase's seal moves into the vault (keystore.vault_enabled_hook).
    if [[ "$(agenti_keystore status 2>/dev/null | agenti_json_field seal)" == passphrase ]]; then
        cat <<EOF
It replaces your API key passphrase: unlocking the vault unlocks the API keys
too, so it is the only one you need to keep from now on. You can use the same
passphrase again or choose a new one.
EOF
    fi
    if [[ $assume_yes -ne 1 ]]; then
        local reply; read -r -p "continue? [y/N] " reply
        [[ "$reply" =~ ^[Yy]$ ]] || { echo "nothing changed."; exit 0; }
    fi

    trap _enable_rollback EXIT
    install -m 0600 -o root -g root /dev/null "$IMG"; _E_MADE_IMG=1
    fallocate -l "$SIZE" "$IMG" 2>/dev/null \
        || dd if=/dev/zero of="$IMG" bs=1M count=$(( ${SIZE%G} * 1024 )) status=none
    ok "$IMG allocated (0600 root:root)"
    if [[ $from_stdin -eq 1 ]]; then
        printf '%s' "$pp" | cryptsetup luksFormat --type luks2 --batch-mode --key-file=- "$IMG" \
            || die "luksFormat failed"
        printf '%s' "$pp" | cryptsetup open --key-file=- "$IMG" "$MAPPER" \
            || die "could not open the new container"
        pp=""
    else
        echo; echo "formatting LUKS2 — choose the passphrase (asked TWICE):"
        cryptsetup luksFormat --type luks2 --batch-mode --verify-passphrase "$IMG" || die "luksFormat failed"
        echo; echo "opening it (passphrase again):"
        cryptsetup open "$IMG" "$MAPPER" || die "could not open the new container"
    fi
    mkfs.ext4 -q -L agenti-data "$DEV" || die "mkfs.ext4 failed"
    ok "encrypted filesystem created"

    _E_STAGING=$(mktemp -d)
    mount "$DEV" "$_E_STAGING" || die "could not mount the new filesystem"
    begin_moving
    no_active_runs          # again: none may have started since the first check
    cp -a "$DATA/." "$_E_STAGING/" || die "copy failed — $DATA is untouched"
    same_tree "$DATA" "$_E_STAGING" || die "the copy does not match — $DATA is untouched"
    agenti_reapply_append_only "$_E_STAGING"
    nothing_written || die "something wrote to $DATA while it was copied; nothing was changed. Try again"
    ok "data copied into the container and checked"
    umount "$_E_STAGING"; rmdir "$_E_STAGING"; _E_STAGING=""

    local had_key=0
    # A plain key file from before 0.1.4 (keystore.py encrypts it below), in a
    # key tier: the key store's own list, never a file a run wrote in its slot.
    local plain; plain=$(agenti_keystore status 2>/dev/null | agenti_json_field plain_tiers) || plain=""
    [[ -n "$plain" && "$plain" != "[]" ]] && had_key=1
    mv "$DATA" "$DATA.pre-vault"; _E_MOVED=1
    install -d -o root -g root -m 0751 "$DATA"
    # Locked, the data root must stay empty: nothing can create files in an
    # immutable folder, so no run or tool can quietly write data to the bare disk.
    chattr +i "$DATA" || die "chattr +i failed on $DATA (does this filesystem support it?)"
    printf '# Written by `agenti vault enable`; removing it turns the vault off.\nIMAGE=%s\nMAPPER=%s\n' \
        "$IMG" "$MAPPER" > "$AGENTI_VAULT_CONF"
    chmod 0644 "$AGENTI_VAULT_CONF"
    mount "$DEV" "$DATA" || die "could not mount the vault at $DATA"
    chown root:root "$DATA"; chmod 0751 "$DATA"
    _E_DONE=1; trap - EXIT
    ok "vault mounted at $DATA"
    end_moving
    # The plaintext original holds append-only files (team channels, audit
    # logs): cleared first, and the delete is checked, not assumed (N14).
    chattr -R -a "${DATA:?}.pre-vault" 2>/dev/null || true
    rm -rf "${DATA:?}.pre-vault" || true
    if [[ -e "${DATA:?}.pre-vault" ]]; then
        warn "the unencrypted original at $DATA.pre-vault could NOT be fully deleted — delete it now:"
        warn "  sudo chattr -R -a $DATA.pre-vault && sudo rm -rf $DATA.pre-vault"
    else
        ok "the unencrypted original was deleted (the checked copy is in the vault)"
    fi
    local ks_out seal
    if ks_out=$(agenti_keystore vault-enabled 2>/dev/null); then
        seal=$(printf '%s' "$ks_out" | agenti_json_field seal)
        ok "API keys sealed by $seal: $( [[ "$seal" == vault ]] && echo "unlocking the vault unlocks them" || echo "they unlock by themselves")"
    else
        warn "the API keys could not follow the vault: $(printf '%s' "$ks_out" | agenti_json_field error) (sudo agenti keys status)"
    fi
    rerender_units

    echo; echo "vault enabled."
    [[ $had_key -eq 1 ]] && cat <<EOF

  An API key was stored unencrypted before. It is encrypted now, but deleted
  files can survive on the disk until overwritten: rotate that key at the
  provider and save the new one (Settings → AI providers).
EOF
    cat <<EOF

  After every boot:  sudo agenti vault unlock
EOF
}


# ---------------------------------------------------------------------------
_D_STAGE=""
_disable_cleanup() {
    rm -f "$AGENTI_VAULT_MOVING"
    [[ -n "$_D_STAGE" && -e "$_D_STAGE" ]] || return 0
    if is_mounted; then
        chattr -R -a "$_D_STAGE" 2>/dev/null || true
        rm -rf "${_D_STAGE:?}" && warn "vault disable did not finish; the unencrypted copy was removed and the vault is untouched" >&2
    else
        warn "vault disable did not finish; an UNENCRYPTED copy of the data is at $_D_STAGE" >&2
    fi
}
cmd_disable() {
    agenti_vault_enabled || { ok "the vault is already off"; exit 0; }
    is_mounted || die "unlock the vault first so the data can be copied out:  sudo agenti vault unlock"
    no_active_runs
    local need avail stage="$AGENTI_STATE/data.plain"
    [[ -e "$stage" ]] && die "$stage exists from an earlier attempt. Check it, then remove it."
    need=$(du -sk "$DATA" | cut -f1)
    avail=$(df -Pk "$AGENTI_STATE" | awk 'NR==2 {print $4}')
    (( avail > need )) || die "not enough free disk to copy the data ($((need / 1024)) MB) out of the vault."
    cat <<EOF
This turns the vault OFF: every engagement's data ($((need / 1024)) MB) is copied
OUT of the encrypted container into a plain folder at $DATA. After that the
data is only as protected as this disk.
EOF
    local reply; read -r -p "continue? [y/N] " reply
    [[ "$reply" =~ ^[Yy]$ ]] || { echo "nothing changed."; exit 0; }

    # The API keys' seal lives in the vault: give it a new home first, or the
    # key that decrypts them would land on the bare disk beside them.
    local ks; ks=$(agenti_keystore status 2>/dev/null)
    if [[ "$(printf '%s' "$ks" | agenti_json_field seal)" == vault ]]; then
        local ks_args=(vault-disabling) kp=""
        if [[ "$(printf '%s' "$ks" | agenti_json_field tpm)" != True ]]; then
            echo
            echo "The API keys unlock with the vault today. Without it they need a key passphrase"
            echo "(no TPM chip here): an admin types it after every restart."
            kp=$(agenti_read_new_passphrase "key passphrase") || exit 1
            ks_args+=(--passphrase-stdin)
        fi
        local ks_out
        ks_out=$(printf '%s\n' "$kp" | agenti_keystore "${ks_args[@]}" 2>/dev/null) \
            || die "the API keys could not leave the vault: $(printf '%s' "$ks_out" | agenti_json_field error) — nothing was changed"
        kp=""
        ok "API keys now sealed by $(printf '%s' "$ks_out" | agenti_json_field seal)"
    fi

    # Whatever ends this from here on (Ctrl-C, a dropped connection, a failed
    # step), no unencrypted copy stays behind unsaid (audit run 4).
    trap _disable_cleanup EXIT
    trap 'exit 130' INT TERM HUP
    _D_STAGE="$stage"
    install -d -o root -g root -m 0751 "$stage"
    begin_moving
    ( no_active_runs ) || die "a run started while the data was about to move"
    cp -a "$DATA/." "$stage/" || die "copy failed"
    rm -rf "${stage:?}/lost+found"
    same_tree "$DATA" "$stage" || die "the copy does not match"
    agenti_reapply_append_only "$stage"
    nothing_written || die "something wrote to $DATA while it was copied. Try again"
    ok "data copied out and checked"
    umount "$DATA" || die "could not unmount $DATA (something still uses it)"
    cryptsetup close "$MAPPER" || true
    chattr -i "$DATA" 2>/dev/null || true
    rmdir "$DATA"
    mv "$stage" "$DATA"
    _D_STAGE=""
    chown root:root "$DATA"; chmod 0751 "$DATA"
    rm -f "$AGENTI_VAULT_CONF"
    end_moving
    ok "data is a plain folder at $DATA again"
    rerender_units
    cat <<EOF

vault disabled. The container still holds the old encrypted copy:
  $IMG
Delete it once you are sure you do not need it:  sudo rm $IMG
EOF
}


# ---------------------------------------------------------------------------
# Wrong passphrases from the browser, one epoch second per line. Each attempt
# already costs an admin a fresh re-authentication; this also stops a taken-over
# admin session from guessing on. The terminal is never limited: whoever is
# root there could copy the container and guess offline anyway.
WEB_TRIES="${AGENTI_VAULT_TRIES:-/run/agenti-vault.tries}" WEB_TRIES_MAX=5 WEB_TRIES_WINDOW=900
web_tries_left() {
    local since n=0
    since=$(( $(date +%s) - WEB_TRIES_WINDOW ))
    [[ ! -f "$WEB_TRIES" ]] || n=$(awk -v s="$since" '$1 + 0 > s' "$WEB_TRIES" | wc -l)
    (( n < WEB_TRIES_MAX ))
}
# The exit statuses cmd_vault_unlock_web (agenti) tells apart.
WRONG_PASSPHRASE=3 TOO_MANY_TRIES=4

unlock_keys() {
    local ks_out state
    if ks_out=$(agenti_keystore unlock --auto 2>/dev/null); then
        state=$(printf '%s' "$ks_out" | agenti_json_field state)
        [[ "$state" != unlocked ]] || ok "API keys unlocked"
        [[ "$state" != locked ]] \
            || warn "the API keys use their own passphrase: sudo agenti keys unlock"
    else
        warn "the API keys did not unlock: $(printf '%s' "$ks_out" | agenti_json_field error)"
    fi
}

# --passphrase-stdin: the browser's path (user's decision, 2026-12-22), reached
# only through `agenti vault unlock --grant` after an admin re-authenticated.
# The passphrase is one line on stdin, held in this shell's memory and handed
# to cryptsetup on its stdin: never an argument, a file or a log line.
cmd_unlock() {
    local from_stdin=0 pp="" rc=0
    case "${1:-}" in
        "") ;;
        --passphrase-stdin) from_stdin=1; IFS= read -r pp || true ;;
        *) die "unknown option for vault unlock: $1" ;;
    esac
    agenti_vault_enabled || { ok "the vault is off — there is nothing to unlock (data: $DATA)"; exit 0; }
    need_cryptsetup
    [[ -f "$IMG" ]] || die "the container $IMG is missing (vault enabled in $AGENTI_VAULT_CONF)."
    # The keys too: locked on their own (agenti keys lock), they open with the vault.
    if is_mounted; then ok "already unlocked and mounted at $DATA"; unlock_keys; exit 0; fi
    if [[ $from_stdin -eq 1 ]]; then
        web_tries_left || { echo "ERROR: too many wrong passphrases" >&2; exit "$TOO_MANY_TRIES"; }
        # An open but unmounted container still asks for the passphrase here.
        local -a how=(open --key-file=- "$IMG" "$MAPPER")
        ! is_open || how=(open --test-passphrase --key-file=- "$IMG")
        printf '%s' "$pp" | cryptsetup "${how[@]}" || rc=$?
        pp=""
        if [[ $rc -eq 2 ]]; then        # cryptsetup: no key slot opens with it
            ( umask 077; date +%s >> "$WEB_TRIES" )
            echo "ERROR: that is not the vault passphrase" >&2; exit "$WRONG_PASSPHRASE"
        fi
        [[ $rc -eq 0 ]] || die "the container could not be opened (cryptsetup exit $rc)"
        ok "LUKS opened"
    elif ! is_open; then
        # Do not guess a cause: a wrong passphrase, a canceled prompt and a
        # damaged header all exit non-zero, and guessing wrong makes a harmless
        # cancel look like data loss.
        cryptsetup open "$IMG" "$MAPPER" \
            || die "vault not unlocked — wrong passphrase, canceled, or a damaged container"
        ok "LUKS opened"
    else
        ok "LUKS already open"
    fi
    [[ -d "$DATA" ]] || { install -d -o root -g root -m 0751 "$DATA"; chattr +i "$DATA" 2>/dev/null || true; }
    # Never mount OVER files: that would hide them (and they would be unencrypted).
    if [[ -n "$(ls -A "$DATA" 2>/dev/null)" ]]; then
        cryptsetup close "$MAPPER" 2>/dev/null || true
        die "$DATA has files in it but the vault is not mounted. Mounting would hide them. Investigate before retrying."
    fi
    mount "$DEV" "$DATA" || { cryptsetup close "$MAPPER"; die "mount failed"; }
    chown root:root "$DATA"; chmod 0751 "$DATA"
    rm -f "$WEB_TRIES"          # someone knows it, here or in the browser: no more pause
    ok "mounted at $DATA"
    provision_data
    rerender_units              # an upgrade made while it was locked could not see the built agents
    unlock_keys
    echo; echo "unlocked. Agents can run until you lock or power off."
}

cmd_lock() {
    agenti_vault_enabled || { ok "the vault is off — there is nothing to lock (data: $DATA)"; exit 0; }
    agenti_keystore lock >/dev/null 2>&1 && ok "API keys locked" || true
    if is_mounted; then
        if ! umount "$DATA" 2>/dev/null; then
            echo "cannot unmount — something is using $DATA:" >&2
            fuser -vm "$DATA" 2>&1 | head -10 >&2 || true
            die "stop the runs (sudo systemctl stop 'agenti-*-instance@*') and retry"
        fi
        ok "unmounted $DATA"
    else
        warn "$DATA was not mounted"
    fi
    if is_open; then cryptsetup close "$MAPPER" && ok "LUKS closed — the data is ciphertext at rest"
    else warn "LUKS was not open"; fi
    echo; echo "locked. $DATA is an empty, immutable folder; nothing that needs data can start."
}

cmd_passphrase() {
    agenti_vault_enabled || die "the vault is off, so it has no passphrase. Turn it on:  sudo agenti vault enable"
    need_cryptsetup
    [[ -f "$IMG" ]] || die "the container $IMG is missing."
    printf 'Changing the vault passphrase. YOUR DATA IS NOT TOUCHED —\nLUKS rewrites a key slot, not the volume.\n\n'
    cryptsetup luksChangeKey "$IMG" || die "the passphrase was not changed"
    ok "passphrase changed"
}


# One vault operation at a time: two enables at once lost a whole freshly
# enabled vault (audit run 3, F69).
take_vault_lock() {
    exec 9>/run/agenti-vault.lock
    flock -n 9 || die "another vault operation is running; wait for it to finish, then try again"
}
# Writers are kept out while data moves (agenti_data_ready says not ready).
# No trap of its own (enable's rollback trap must stay): every way out clears it.
begin_moving() { : > "$AGENTI_VAULT_MOVING"; }
end_moving() { rm -f "$AGENTI_VAULT_MOVING"; }

verb="${1:-status}"; [[ $# -gt 0 ]] && shift
case "$verb" in enable|disable|unlock|lock) take_vault_lock ;; esac
case "$verb" in
    status)     cmd_status ;;
    enable)     cmd_enable "$@" ;;
    disable)    cmd_disable ;;
    unlock)     cmd_unlock "$@" ;;
    lock)       cmd_lock ;;
    passphrase) cmd_passphrase ;;
    *) usage >&2; die "unknown vault command '$verb'" ;;
esac
