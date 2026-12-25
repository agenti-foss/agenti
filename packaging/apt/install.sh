#!/bin/sh
# Agenti installer: adds Agenti's apt repository and installs Agenti.
#
#   curl -fsSL https://apt.agenti-foss.org/install.sh | sudo sh
#
# What it does, all of which can be done by hand (docs/help/installing.md):
#   1. downloads the release key file and takes from it only the key whose
#      fingerprint is 2D6F 55F9 385B 8C76 0C2E 95BD 8111 66F5 1B2D AE49
#      (refusing the file if that key is not in it);
#   2. saves that one key as /usr/share/keyrings/agenti-archive-keyring.asc;
#   3. adds /etc/apt/sources.list.d/agenti.sources, trusted ONLY with that key;
#   4. apt-get update, then apt-get install agenti (apt picks amd64 or arm64).
# Set AGENTI_NO_INSTALL=1 to stop after step 3.
# In a terminal it shows progress and keeps apt's own output in
# /var/log/agenti-install.log; anywhere else (a pipe, a log, TERM=dumb,
# AGENTI_PLAIN=1) it prints plain lines and apt's output as it comes.
set -eu

FPR=2D6F55F9385B8C760C2E95BD811166F51B2DAE49
BASE=https://apt.agenti-foss.org
KEYRING=/usr/share/keyrings/agenti-archive-keyring.asc
SOURCES=/etc/apt/sources.list.d/agenti.sources

LOG=/var/log/agenti-install.log

# ---- how it looks -----------------------------------------------------------
fancy=0
[ -t 1 ] && [ "${TERM:-dumb}" != dumb ] && [ "${AGENTI_PLAIN:-0}" != 1 ] && fancy=1
B='' D='' G='' C='' R='' N=''
if [ $fancy = 1 ] && [ -z "${NO_COLOR:-}" ]; then
    B=$(printf '\033[1m') D=$(printf '\033[2m') G=$(printf '\033[32m') C=$(printf '\033[36m') R=$(printf '\033[31m') N=$(printf '\033[0m')
fi
case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in
    *[Uu][Tt][Ff]*) TICK='✓' CROSS='✗' FULL='━' REST='─' SPIN='⠋ ⠙ ⠹ ⠸ ⠼ ⠴ ⠦ ⠧ ⠇ ⠏' ;;
    *) TICK='*' CROSS='x' FULL='#' REST='-' SPIN='| / - \' ;;
esac
ticker='' tmp=''

banner() {
    [ $fancy = 1 ] || return 0
    printf '\n%s' "$C$B"
    cat <<'ART'
      _                    _   _
     / \   __ _  ___ _ __ | |_(_)
    / _ \ / _` |/ _ \ '_ \| __| |
   / ___ \ (_| |  __/ | | | |_| |
  /_/   \_\__, |\___|_| |_|\__|_|
          |___/
ART
    printf '%s  %sself-hosted, agentic security testing%s\n\n' "$N" "$D" "$N"
}

# say <what is done> [<detail>]: one finished step.
say() {
    if [ $fancy = 1 ]; then printf '\r\033[K  %s%s%s %-34s %s%s%s\n' "$G" "$TICK" "$N" "$1" "$D" "${2:-}" "$N"
    else echo "$1${2:+: $2}"; fi
}

# The moving line: a spinner, the step, a bar and what is happening now, drawn
# from "$tmp/now" ("<percent or ->|<step>|<detail>") until stop_line.
start_line() {
    [ $fancy = 1 ] || return 0
    printf -- '-|%s|\n' "$1" >"$tmp/now"
    ( set +e; trap 'exit 0' TERM
      while :; do
        for s in $SPIN; do
            IFS='|' read -r pct step detail <"$tmp/now" 2>/dev/null
            cols=$(stty size </dev/tty 2>/dev/null | cut -d' ' -f2); [ "${cols:-0}" -gt 0 ] 2>/dev/null || cols=80
            bar=''
            if [ "$pct" != - ] && [ "$cols" -ge 60 ]; then
                n=$((pct * 24 / 100)) i=0 full='' rest=''
                while [ $i -lt 24 ]; do
                    if [ $i -lt $n ]; then full="$full$FULL"; else rest="$rest$REST"; fi
                    i=$((i + 1))
                done
                bar="$C$full$N$D$rest$N $(printf '%3d' "$pct")%  "
                room=$((cols - 50))
            else room=$((cols - 24)); fi
            [ $room -gt 0 ] || room=1
            printf '\r\033[K  %s%s%s %-12s %s%s%s%s' "$C" "$s" "$N" "$step" "$bar" "$D" "$(printf '%s' "$detail" | cut -c1-$room)" "$N"
            sleep 0.1
        done
      done ) &
    ticker=$!
}
stop_line() {
    [ -n "$ticker" ] || return 0
    kill "$ticker" 2>/dev/null; wait "$ticker" 2>/dev/null || true
    ticker=''; printf '\r\033[K'
}
cleanup() { stop_line; [ -z "$tmp" ] || rm -rf "$tmp"; }
trap cleanup EXIT
trap 'exit 130' INT TERM

die() {
    stop_line
    [ $fancy = 1 ] && printf '  %s%s%s ' "$R" "$CROSS" "$N" >&2
    echo "agenti install: $*" >&2; exit 1
}

# apt_get <arguments>: apt-get, asking nothing. In a terminal its own output
# goes to the log and its progress (APT::Status-Fd) to the moving line.
apt_get() {
    if [ $fancy != 1 ]; then apt-get "$@"; return; fi
    rm -f "$tmp/progress"; mkfifo "$tmp/progress"
    DEBIAN_FRONTEND=noninteractive apt-get -o APT::Status-Fd=3 -o Dpkg::Use-Pty=0 -o DPkg::Lock::Timeout=300 \
        -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold \
        "$@" 3>"$tmp/progress" >>"$LOG" 2>&1 </dev/null &
    apt_pid=$!
    # dlstatus:<n>:<percent>:<text> while downloading, pmstatus:<package>:<percent>:<text> while installing
    while IFS=: read -r kind _ pct text; do
        case "$kind" in
            dlstatus) step=Downloading; text="file ${text#Retrieving file }" ;;
            pmstatus) step=Installing ;;
            *) continue ;;
        esac
        pct=${pct%%.*}
        case "$pct" in ''|*[!0-9]*) pct=0 ;; esac
        text=${text%% (a[mr][dm]64)}
        case "$text" in
            "Running dpkg"*) text="unpacking" ;;
            *agenti-runtime*) [ "$kind" = pmstatus ] && text="Agenti's own Python, and Claude Code from PyPI" ;;
            *"onfiguring agenti"*|*"etting up agenti"*) text="setting up Agenti" ;;
        esac
        printf '%s|%s|%s\n' "$pct" "$step" "$text" >"$tmp/now.new" && mv "$tmp/now.new" "$tmp/now"
    done <"$tmp/progress"
    wait "$apt_pid"
}
# The end of apt's output, for a step that failed.
show_log() { stop_line; [ $fancy != 1 ] || { tail -n 25 "$LOG" >&2; echo "  (all of it: $LOG)" >&2; }; }

banner
[ "$(id -u)" -eq 0 ] || die "run it as root: curl -fsSL $BASE/install.sh | sudo sh"
command -v apt-get >/dev/null || die "this installer needs apt (Kali or Debian)."
arch=$(dpkg --print-architecture)
case "$arch" in
    amd64|arm64) ;;
    *) die "no Agenti packages for '$arch' yet (amd64 and arm64 only)." ;;
esac

tmp=$(mktemp -d)
[ $fancy != 1 ] || ( umask 077; : >"$LOG" )
system=$(sed -n 's/^PRETTY_NAME="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' /etc/os-release 2>/dev/null || true)
[ $fancy = 1 ] && say "This machine is supported" "${system:-Linux}, $arch"

missing=""
command -v curl >/dev/null || missing="$missing curl"
command -v gpg >/dev/null || missing="$missing gpg"
if [ -n "$missing" ]; then
    [ $fancy = 1 ] || echo "Installing what the installer needs:$missing"
    start_line "Preparing"
    # shellcheck disable=SC2086  # a list of names
    apt_get update -q && apt_get install -y -q $missing \
        || die "could not install$missing. Install them yourself (sudo apt install$missing) and run this again."
    stop_line
fi

mkdir -m 0700 "$tmp/gnupg"; GNUPGHOME="$tmp/gnupg"; export GNUPGHOME
# A wrong clock is the usual cause of both a "certificate is not yet valid"
# download and a "not live until" package list (a restored VM, a dual-boot PC).
clock_die() {
    grep -q -i -e "not live until" -e "not yet valid" -e "not valid yet" -e "certificate has expired" "$1" \
        && die "this machine's clock is wrong (it reads $(date -u '+%Y-%m-%d %H:%M UTC')). Fix it: sudo timedatectl set-ntp true  (check: date -u), then run this again."
    return 0
}
if ! curl -fsSL "$BASE/agenti-release-key.asc" -o "$tmp/key.asc" 2>"$tmp/curl.log"; then
    cat "$tmp/curl.log" >&2; clock_die "$tmp/curl.log"
    die "could not download $BASE/agenti-release-key.asc. Check the network and try again."
fi
# Only the release key itself goes into the keyring, never the downloaded
# file: a file holding the release key AND another key (public or secret)
# would otherwise make apt trust the other key too (audit run 3, F06). gpg
# imports the file into this run's empty key folder and exports exactly one
# key, by its full fingerprint; the export must then hold one primary key,
# that one, and nothing else.
gpg --batch --quiet --import "$tmp/key.asc" 2>/dev/null || true
gpg --batch --armor --export --export-options export-minimal "$FPR" >"$tmp/release.asc" 2>/dev/null || true
primaries=$(gpg --show-keys --with-colons "$tmp/release.asc" 2>/dev/null | grep -c -E '^(pub|sec):' || true)
got=$(gpg --show-keys --with-colons "$tmp/release.asc" 2>/dev/null | awk -F: '/^fpr/{print $10; exit}')
[ "$primaries" = 1 ] && [ "$got" = "$FPR" ] \
    || die "the downloaded key file does not hold the release key $FPR. Not trusting it; nothing was changed."

install -m 0644 "$tmp/release.asc" "$KEYRING"
cat > "$SOURCES" <<EOF
Types: deb
URIs: $BASE
Suites: stable
Components: main
Signed-By: $KEYRING
Valid-Until-Max: 7776000
EOF
if [ $fancy = 1 ]; then say "Added the signed repository" "trusted only with key 2D6F 55F9 … 1B2D AE49"
else echo "Added Agenti's apt repository ($SOURCES), trusted only with key $FPR."; fi

[ "${AGENTI_NO_INSTALL:-0}" = 1 ] && { echo "AGENTI_NO_INSTALL=1: stopping here. Install with: sudo apt install agenti"; exit 0; }
start_line "Reading"
if ! apt-get update -q >"$tmp/update.log" 2>&1; then
    stop_line; cat "$tmp/update.log" >&2; clock_die "$tmp/update.log"
    die "apt-get update failed; see the messages above. The repository stays configured: fix the cause, then: sudo apt update && sudo apt install agenti"
fi
stop_line
if [ $fancy = 1 ]; then cat "$tmp/update.log" >>"$LOG"; say "Read the package lists"; else cat "$tmp/update.log"; fi
had=$(dpkg-query -W -f '${Status} ${Version}' agenti 2>/dev/null | sed -n 's/^install ok installed //p' || true)
start_line "Installing"
if ! apt_get install -y agenti; then
    show_log
    die "installing agenti failed; see the messages above. Try again with: sudo apt install agenti"
fi
stop_line
if [ $fancy = 1 ]; then
    now=$(dpkg-query -W -f '${Version}' agenti 2>/dev/null || true)
    if [ -n "$had" ] && [ "$had" = "$now" ]; then done_line="Agenti $now is already installed"
    elif [ -n "$had" ]; then done_line="Updated Agenti to $now"
    else done_line="Installed Agenti $now"; fi
    say "$done_line" "updates: sudo apt update && sudo apt upgrade"
    # What the package warned about (an address, a certificate, a key) is not lost in the log.
    sed -n 's/^ *\[WARN\] /  ! /p' "$LOG"
else
    echo
    echo "Agenti is installed. Updates arrive with the usual: sudo apt update && sudo apt upgrade"
fi
# The package's own scripts never print the setup code (apt keeps their output
# in term.log, which group adm can read). This script runs outside dpkg and
# shows it once, as the very last thing, on the installer's own terminal. Not a
# terminal (cloud-init, a redirect): that output is a log, so only how to see it.
next=$(/usr/bin/agenti setup-code --if-needed 2>/dev/null || true)
[ -t 1 ] || [ -z "$next" ] || next=$(printf '%s\n' "$next" | sed 's|^\( *Setup code: *\).*|\1shown by: sudo agenti setup-code|')
if [ -n "$next" ]; then
    [ $fancy != 1 ] || next=$(printf '%s' "$next" | sed -e "s|^ *https\{0,1\}://.*|$C$B&$N|" -e "s|^\( *Setup code: *\)\(.*\)|\1$G$B\2$N|")
    printf '%s\n\n' "$next"
else
    [ $fancy != 1 ] || echo
    echo "Open the GUI: $(/usr/bin/agenti gui status 2>/dev/null | sed -n 's/^ *open: *\([^ ]*\).*/\1/p')"
fi
