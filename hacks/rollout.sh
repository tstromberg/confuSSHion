#!/bin/sh
# Roll out confuSSHion across the fleet listed in NODES_FILE:
# first host is the master (make deploy-master), remaining hosts are honeypots (make deploy).
#
# Usage:
#   make rollout
#   make rollout-random             # re-roll workers only via deploy-random
#   make rollout-linux              # re-roll workers onto a Linux distro
#   make rollout-windows            # re-roll workers onto a Windows flavor
#   make rollout-master             # redeploy only the master
#   DRY_RUN=1 make rollout-random    # preview selected workers
#   DRY_RUN=1 make rollout
#   HOSTS="scan-lax scan-dfw" make rollout
#   PHASES=master make rollout
#   SKIP="ionos-de" make rollout
#
# Env:
#   NODES_FILE     host list, first line master, rest honeypots (default ~/confusion-nodes.txt)
#   REPO           remote checkout path, relative to $HOME or absolute (default confuSSHion)
#   HOSTS          space-separated subset of hosts from NODES_FILE to update
#   SKIP           space-separated hosts to leave alone
#   PHASES         which of "master honeypots" to run (default "master honeypots")
#   BATCH          honeypots deployed concurrently, 0 for all (default 0)
#   TIMEOUT        seconds before a wedged deploy is killed, 0 disables (default 900)
#   DEPLOY_TARGET        make target for honeypots (default deploy)
#   BEAMLINE_TOKEN_FILE  Atomdrift Beamline token file synced to honeypots (default ~/.tok/beamline-con)
#   DRY_RUN              set to anything to print the plan and stop
#   TRACE                set to anything to run under set -x

set -eu
[ -n "${TRACE:-}" ] && set -x

NODES_FILE="${NODES_FILE:-$HOME/confusion-nodes.txt}"
REPO="${REPO:-confuSSHion}"
HOSTS="${HOSTS:-}"
SKIP="${SKIP:-}"
PHASES="${PHASES:-master honeypots}"
BATCH="${BATCH:-0}"
TIMEOUT="${TIMEOUT:-900}"
DEPLOY_TARGET="${DEPLOY_TARGET:-deploy}"
BEAMLINE_TOKEN_FILE="${BEAMLINE_TOKEN_FILE:-${HOME:-}/.tok/beamline-con}"
DRY_RUN="${DRY_RUN:-}"

log()  { printf '==> %s\n' "$*"; }
note() { printf '    %s\n' "$*"; }
warn() { printf '!!! %s\n' "$*" >&2; }
die()  { warn "$*"; exit 1; }

sh_quote() {
    printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

read_token_file() {
    if [ -s "$1" ]; then
        awk '!/^[[:space:]]*#/ && NF {
            gsub(/^[[:space:]]+|[[:space:]]+$/, "")
            if ($0 ~ /^[^=]+=.+$/ && $0 !~ /^[^=]+==+$/) {
                sub(/^[^=]*=/, "")
                gsub(/^[[:space:]]+|[[:space:]]+$/, "")
            }
            print
            exit
        }' "$1"
    fi
}

beamline_token=""
beamline_token_src=""
if [ -n "${TRACE:-}" ]; then set +x; fi
if [ -n "${ATOMDRIFT_TOKEN:-}" ]; then
    beamline_token="$ATOMDRIFT_TOKEN"
    beamline_token_src="ATOMDRIFT_TOKEN"
elif [ -s "$BEAMLINE_TOKEN_FILE" ]; then
    beamline_token="$(read_token_file "$BEAMLINE_TOKEN_FILE")"
    if [ -n "$beamline_token" ]; then
        beamline_token_src="$BEAMLINE_TOKEN_FILE"
    fi
fi
if [ -n "${TRACE:-}" ]; then set -x; fi

case "$BATCH" in
    ''|*[!0-9]*) die "BATCH must be a non-negative integer, got '$BATCH'" ;;
esac
case "$TIMEOUT" in
    ''|*[!0-9]*) die "TIMEOUT must be a non-negative integer, got '$TIMEOUT'" ;;
esac
case "$DEPLOY_TARGET" in
    ''|-*|*[!A-Za-z0-9_-]*) die "unsafe DEPLOY_TARGET: '$DEPLOY_TARGET'" ;;
esac

want_master=0
want_honeypots=0
for phase in $PHASES; do
    case "$phase" in
        master)    want_master=1 ;;
        honeypots) want_honeypots=1 ;;
        *)         die "unknown phase '$phase' (expected: master, honeypots)" ;;
    esac
done

[ -r "$NODES_FILE" ] || die "cannot read nodes file: $NODES_FILE"

# --- Parse nodes file --------------------------------------------------------

master=""
honeypots=""
seen=" "
while IFS= read -r line || [ -n "$line" ]; do
    line=$(printf '%s' "$line" | tr -d '\r' | sed -e 's/#.*//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
    [ -n "$line" ] || continue
    case "$line" in
        -*|*[!A-Za-z0-9._@-]*)
            die "unsafe host name in $NODES_FILE: '$line'"
            ;;
    esac
    case "$seen" in
        *" $line "*)
            warn "duplicate host in $NODES_FILE ignored: $line"
            continue
            ;;
    esac
    seen="$seen$line "
    if [ -z "$master" ]; then
        master="$line"
    else
        honeypots="$honeypots $line"
    fi
done < "$NODES_FILE"

[ -n "$master" ] || die "no hosts found in $NODES_FILE"

if [ -n "$HOSTS" ]; then
    for h in $HOSTS; do
        case "$seen" in
            *" $h "*) ;;
            *) die "host '$h' from HOSTS is not listed in $NODES_FILE" ;;
        esac
    done
fi

is_selected() {
    h="$1"
    if [ -n "$HOSTS" ]; then
        case " $HOSTS " in
            *" $h "*) ;;
            *) return 1 ;;
        esac
    fi
    case " $SKIP " in
        *" $h "*)
            note "skipping $h"
            return 1
            ;;
    esac
    return 0
}

run_master=""
if [ "$want_master" -eq 1 ] && is_selected "$master"; then
    run_master="$master"
fi

run_honeypots=""
if [ "$want_honeypots" -eq 1 ]; then
    for h in $honeypots; do
        if is_selected "$h"; then
            run_honeypots="$run_honeypots $h"
        fi
    done
fi

if [ -z "$run_master" ] && [ -z "$run_honeypots" ]; then
    die "no hosts selected to roll out"
fi

case "$REPO" in
    /*) repo_display="$REPO" ;;
    *)  repo_display='~'"/$REPO" ;;
esac

log "Plan (nodes: $NODES_FILE, repo: $repo_display)"
if [ -n "$run_master" ]; then
    note "master:    $run_master (deploy-master)"
fi
if [ -n "$run_honeypots" ]; then
    note "honeypots:$run_honeypots ($DEPLOY_TARGET)"
    if [ -n "$beamline_token_src" ]; then
        note "beamline:  $beamline_token_src -> ~/.tok/beamline-con"
    fi
fi

if [ -n "$DRY_RUN" ]; then
    log "DRY_RUN set; stopping here"
    exit 0
fi

# --- SSH multiplexing & workspace --------------------------------------------

# Under /tmp, not $TMPDIR: Unix socket paths are limited to 104 bytes on macOS,
# and $TMPDIR plus ssh's %C hash easily exceeds that.
work="$(mktemp -d /tmp/confusshion-rollout.XXXXXX)"
ctl="$work/ssh"
mkdir -p "$ctl"

# shellcheck disable=SC2329
cleanup() {
    for sock in "$ctl"/*; do
        [ -S "$sock" ] && ssh -o "ControlPath=$sock" -O exit x >/dev/null 2>&1 || true
    done
    rm -rf "$work"
}
trap cleanup EXIT INT TERM

run_ssh() {
    ssh \
        -o ControlMaster=auto \
        -o "ControlPath=$ctl/%C" \
        -o ControlPersist=900 \
        -o ConnectTimeout=15 \
        -o ServerAliveInterval=30 \
        -o ServerAliveCountMax=3 \
        -o StrictHostKeyChecking=accept-new \
        "$@"
}

# --- Remote script -----------------------------------------------------------

# Exit codes: 90 missing repo, 91 missing gmake on FreeBSD.
remote_script() {
    cat <<'REMOTE'
set -eu
PATH="${PATH:+$PATH:}/usr/local/go/bin:$HOME/go/bin:$HOME/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export PATH
GIT_TERMINAL_PROMPT=0
export GIT_TERMINAL_PROMPT

case "$ROLLOUT_REPO" in
    /*) repo="$ROLLOUT_REPO" ;;
    *)  repo="$HOME/$ROLLOUT_REPO" ;;
esac
[ -d "$repo" ] || exit 90
cd "$repo"

before=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)
git pull --ff-only
after=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)
printf 'commit: %s -> %s\n' "$before" "$after"

mk=make
if [ "$(uname -s)" = "FreeBSD" ]; then
    if command -v gmake >/dev/null 2>&1; then
        mk=gmake
    else
        echo "gmake not found on FreeBSD" >&2
        exit 91
    fi
fi

if [ -n "${ROLLOUT_BEAMLINE_TOKEN:-}" ]; then
    (
        umask 077
        mkdir -p "$HOME/.tok"
        chmod 700 "$HOME/.tok"
        printf '%s\n' "$ROLLOUT_BEAMLINE_TOKEN" > "$HOME/.tok/beamline-con.tmp"
        chmod 600 "$HOME/.tok/beamline-con.tmp"
        mv -f "$HOME/.tok/beamline-con.tmp" "$HOME/.tok/beamline-con"
    )
    unset ROLLOUT_BEAMLINE_TOKEN
fi

"$mk" "$ROLLOUT_TARGET"
REMOTE
}

status_of() {
    if [ -f "$work/$1.status" ]; then
        cut -d' ' -f2 "$work/$1.status"
    else
        printf 'not-reached\n'
    fi
}

show_failure_log() {
    host="$1"
    logfile="$work/$host.log"
    if [ -s "$logfile" ]; then
        printf -- '--- %s (last 20 lines) ---\n' "$host" >&2
        tail -n 20 "$logfile" >&2 || true
    fi
}

connect() {
    host="$1"
    for _ in 1 2 3; do
        if run_ssh -o BatchMode=no -- "$host" 'exit 0' >/dev/null 2>&1; then
            return 0
        fi
    done
    printf '%s UNREACHABLE -\n' "$host" > "$work/$host.status"
    warn "$host: unreachable"
    return 1
}

deploy_host() {
    host="$1"
    target="$2"
    logfile="$work/$host.log"
    started=$(date +%s)

    {
        printf 'ROLLOUT_REPO=%s\n' "$(sh_quote "$REPO")"
        printf 'ROLLOUT_TARGET=%s\n' "$(sh_quote "$target")"
        if [ "$target" != "deploy-master" ] && [ -n "$beamline_token" ]; then
            if [ -n "${TRACE:-}" ]; then set +x; fi
            printf 'ROLLOUT_BEAMLINE_TOKEN=%s\n' "$(sh_quote "$beamline_token")"
            if [ -n "${TRACE:-}" ]; then set -x; fi
        else
            printf 'ROLLOUT_BEAMLINE_TOKEN=\n'
        fi
        remote_script
    } | run_ssh -o BatchMode=yes -- "$host" sh -s >"$logfile" 2>&1 &
    ssh_pid=$!

    killer=""
    if [ "$TIMEOUT" -gt 0 ]; then
        (
            sleep_pid=""
            trap '[ -n "$sleep_pid" ] && kill "$sleep_pid" 2>/dev/null || true; exit 0' TERM INT
            sleep "$TIMEOUT" &
            sleep_pid=$!
            wait "$sleep_pid" 2>/dev/null || exit 0
            : > "$work/$host.timeout"
            kill "$ssh_pid" 2>/dev/null || true
        ) >/dev/null 2>&1 &
        killer=$!
    fi

    rc=0
    wait "$ssh_pid" || rc=$?
    if [ -n "$killer" ]; then
        kill "$killer" 2>/dev/null || true
        wait "$killer" 2>/dev/null || true
    fi
    elapsed=$(( $(date +%s) - started ))

    case "$rc" in
        0)
            printf '%s ok %ss\n' "$host" "$elapsed" > "$work/$host.status"
            log "$host: ok (${elapsed}s)"
            ;;
        90)
            printf '%s no-repo %ss\n' "$host" "$elapsed" > "$work/$host.status"
            warn "$host: repo not found ($repo_display)"
            ;;
        91)
            printf '%s no-gmake %ss\n' "$host" "$elapsed" > "$work/$host.status"
            warn "$host: gmake not found on FreeBSD"
            ;;
        *)
            if [ -e "$work/$host.timeout" ]; then
                printf '%s TIMEOUT %ss\n' "$host" "$elapsed" > "$work/$host.status"
                warn "$host: timed out after ${elapsed}s"
            else
                printf '%s FAILED %ss\n' "$host" "$elapsed" > "$work/$host.status"
                warn "$host: failed (rc=$rc, ${elapsed}s)"
            fi
            ;;
    esac
}

# --- Phase 1: master ---------------------------------------------------------

master_failed=0
if [ -n "$run_master" ]; then
    log "Master: $run_master"
    if connect "$run_master"; then
        deploy_host "$run_master" deploy-master
    fi
    if [ "$(status_of "$run_master")" != "ok" ]; then
        master_failed=1
        show_failure_log "$run_master"
        if [ -n "$run_honeypots" ]; then
            warn "Master deployment failed; halting rollout before touching honeypots"
        fi
    fi
fi

# --- Phase 2: honeypots ------------------------------------------------------

if [ "$master_failed" -eq 0 ] && [ -n "$run_honeypots" ]; then
    # shellcheck disable=SC2086
    set -- $run_honeypots
    while [ $# -gt 0 ]; do
        batch=""
        n=0
        while [ $# -gt 0 ] && { [ "$BATCH" -eq 0 ] || [ "$n" -lt "$BATCH" ]; }; do
            batch="$batch $1"
            shift
            n=$((n + 1))
        done
        log "Opening connections to honeypots..."
        reachable=0
        for host in $batch; do
            if connect "$host"; then
                reachable=$((reachable + 1))
            fi
        done
        if [ "$reachable" -gt 0 ]; then
            log "Deploying $reachable honeypot(s)..."
            for host in $batch; do
                if [ ! -f "$work/$host.status" ]; then
                    deploy_host "$host" "$DEPLOY_TARGET" &
                fi
            done
            wait
            for host in $batch; do
                state=$(status_of "$host")
                case "$state" in
                    ok|UNREACHABLE) ;;
                    *) show_failure_log "$host" ;;
                esac
            done
        fi
    done
fi

# --- Summary -----------------------------------------------------------------

rc=0
log "Summary"
for host in $run_master $run_honeypots; do
    if [ -f "$work/$host.status" ]; then
        state=$(cut -d' ' -f2 "$work/$host.status")
        elapsed=$(cut -d' ' -f3 "$work/$host.status")
    else
        state="skipped"
        elapsed="-"
    fi
    printf '    %-24s %-12s %s\n' "$host" "$state" "$elapsed"
    case "$state" in
        ok) ;;
        *) rc=1 ;;
    esac
done
exit "$rc"
