#!/bin/sh
# rollout-bastille-master.sh - Deploy cmd/master (bots.atomdrift.org) on FreeBSD
# using separate Bastille build and run jails (modeled on atomdrift/prism).
#
# Usage: ./hacks/rollout-bastille-master.sh [build-jail] [run-jail]
# Defaults: build-jail=build, run-jail=bots
#
# Environment:
#   BOTS_LISTEN     - Listen addr inside run jail (default: :8090)
#   PUBLIC_URL      - Public URL for embeds/alerts (default: https://bots.atomdrift.org)
#   SITE_TITLE      - Site title (default: bots.atomdrift.org)
#   BOTS_TOKENS_SRC - Host file with sensor token(s) (default: ~/.tok/bots)
#                     If absent on first deploy, an initial token is auto-generated.
#   LLM_KEY_SRC     - Host file with LLM API key (default: ~/.tok/llm)
#   NTFY_TOPIC      - ntfy.sh topic for Canarytokens webhook alerts (default: confusshion; empty disables)
#   NTFY_TOKEN_SRC  - Optional host file with ntfy token (default: ~/.tok/ntfy)
#   CANARY_SECRET_SRC - Optional host file with Canarytokens webhook secret (default: ~/.tok/canary)

set -ex

BUILD="${1:-build}"
RUN="${2:-bots}"

BOTS_LISTEN="${BOTS_LISTEN:-:8090}"
PUBLIC_URL="${PUBLIC_URL:-https://bots.atomdrift.org}"
SITE_TITLE="${SITE_TITLE:-bots.atomdrift.org}"
NTFY_TOPIC="${NTFY_TOPIC-confusshion}"

die() {
    echo "error: $*" >&2
    exit 1
}

log() {
    echo "==> $*"
}

[ -z "$BUILD" ] || [ -z "$RUN" ] && die "usage: $0 <build-jail> <run-jail>"

# Verify jails are accessible.
doas bastille cmd "$BUILD" true || die "build jail '$BUILD' not accessible"
doas bastille cmd "$RUN" true || die "run jail '$RUN' not accessible"

NEEDS_BOTS_RESTART=0

# --- Build jail setup ---

log "Ensuring DNS resolver is running in build jail ($BUILD)"
doas bastille sysrc "$BUILD" local_unbound_enable=YES >/dev/null
doas bastille service "$BUILD" local_unbound status >/dev/null 2>&1 || \
    doas bastille service "$BUILD" local_unbound start

log "Ensuring build user exists in $BUILD"
doas bastille cmd "$BUILD" id -u bots >/dev/null 2>&1 || \
    doas bastille cmd "$BUILD" pw useradd bots -m -s /bin/sh -c "Bots Master Build"

if ! doas bastille cmd "$BUILD" pkg info -e go gmake >/dev/null 2>&1; then
    log "Installing build dependencies (go, gmake) in $BUILD"
    doas bastille pkg "$BUILD" install -y go gmake
fi

log "Copying source tree to build jail"
doas bastille cmd "$BUILD" rm -rf /home/bots/confuSSHion
doas bastille cp "$BUILD" . /home/bots/confuSSHion
doas bastille cmd "$BUILD" chown -R bots:bots /home/bots/confuSSHion

log "Building confusshion-master binary in $BUILD"
doas bastille cmd "$BUILD" su -l bots -c "cd ~/confuSSHion && gmake build-master"

log "Running master tests in $BUILD"
doas bastille cmd "$BUILD" su -l bots -c "cd ~/confuSSHion && go test ./pkg/ingest ./pkg/master/... ./cmd/master"

# --- Run jail setup ($RUN) ---

log "Ensuring DNS resolver is running in run jail ($RUN)"
doas bastille sysrc "$RUN" local_unbound_enable=YES >/dev/null
doas bastille service "$RUN" local_unbound status >/dev/null 2>&1 || \
    doas bastille service "$RUN" local_unbound start

log "Ensuring unprivileged run user and state directories exist in $RUN"
doas bastille cmd "$RUN" id -u bots >/dev/null 2>&1 || \
    doas bastille cmd "$RUN" pw useradd bots -m -s /bin/sh -c "Bots Master Service"

doas bastille cmd "$RUN" mkdir -p /usr/local/bin /usr/local/etc/rc.d /var/db/bots
doas bastille cmd "$RUN" chown bots:bots /var/db/bots
doas bastille cmd "$RUN" chmod 700 /var/db/bots

# --- Sensor ingest bearer token(s) (~bots/.tok/bots, 0600) ---
BOTS_TOKENS_SRC="${BOTS_TOKENS_SRC:-${HOME:-}/.tok/bots}"
if [ -s "$BOTS_TOKENS_SRC" ]; then
    log "Installing sensor ingest token(s) from ${BOTS_TOKENS_SRC}"
    set +x
    doas bastille cmd "$RUN" su -l bots -c "umask 077; mkdir -p ~/.tok"
    doas bastille cp "$RUN" "$BOTS_TOKENS_SRC" /home/bots/.tok/bots
    doas bastille cmd "$RUN" chown bots:bots /home/bots/.tok/bots
    doas bastille cmd "$RUN" chmod 600 /home/bots/.tok/bots
    set -x
elif ! doas bastille cmd "$RUN" test -s /home/bots/.tok/bots; then
    log "Generating initial sensor ingest token in $RUN:/home/bots/.tok/bots"
    set +x
    _tok=$(doas bastille cmd "$RUN" openssl rand -hex 32)
    [ -z "$_tok" ] && { set -x; die "failed to generate sensor ingest token"; }
    doas bastille cmd "$RUN" su -l bots -c \
        "umask 077; mkdir -p ~/.tok && printf '%s\n' '$_tok' > ~/.tok/bots && chmod 600 ~/.tok/bots"
    unset _tok
    set -x
    log "Generated initial sensor token (inspect with: doas bastille cmd $RUN cat /home/bots/.tok/bots)"
fi

# --- Optional LLM key (~bots/.tok/llm, 0600) ---
LLM_KEY_SRC="${LLM_KEY_SRC:-${HOME:-}/.tok/llm}"
if [ -s "$LLM_KEY_SRC" ]; then
    log "Installing LLM key from ${LLM_KEY_SRC}"
    set +x
    _key=$(head -n 1 "$LLM_KEY_SRC")
    doas bastille cmd "$RUN" su -l bots -c \
        "umask 077; mkdir -p ~/.tok && printf '%s\n' '$_key' > ~/.tok/llm && chmod 600 ~/.tok/llm"
    unset _key
    set -x
elif ! doas bastille cmd "$RUN" test -s /home/bots/.tok/llm; then
    log "NOTE: no LLM key at ${LLM_KEY_SRC}; bots will use deterministic roasts until /home/bots/.tok/llm is installed"
fi

# --- Optional ntfy token (~bots/.tok/ntfy, 0600) ---
NTFY_TOKEN_SRC="${NTFY_TOKEN_SRC:-${HOME:-}/.tok/ntfy}"
if [ -s "$NTFY_TOKEN_SRC" ]; then
    log "Installing ntfy token from ${NTFY_TOKEN_SRC}"
    set +x
    _ntok=$(head -n 1 "$NTFY_TOKEN_SRC")
    doas bastille cmd "$RUN" su -l bots -c \
        "umask 077; mkdir -p ~/.tok && printf '%s\n' '$_ntok' > ~/.tok/ntfy && chmod 600 ~/.tok/ntfy"
    unset _ntok
    set -x
fi

# --- Canarytokens webhook path secret (~bots/.tok/canary, 0600) ---
CANARY_SECRET_SRC="${CANARY_SECRET_SRC:-${HOME:-}/.tok/canary}"
if [ -s "$CANARY_SECRET_SRC" ]; then
    log "Installing Canarytokens webhook secret from ${CANARY_SECRET_SRC}"
    set +x
    _csec=$(head -n 1 "$CANARY_SECRET_SRC")
    doas bastille cmd "$RUN" su -l bots -c \
        "umask 077; mkdir -p ~/.tok && printf '%s\n' '$_csec' > ~/.tok/canary && chmod 600 ~/.tok/canary"
    unset _csec
    set -x
elif ! doas bastille cmd "$RUN" test -s /home/bots/.tok/canary; then
    log "Generating Canarytokens webhook secret in $RUN:/home/bots/.tok/canary"
    set +x
    _csec=$(doas bastille cmd "$RUN" openssl rand -hex 24)
    [ -z "$_csec" ] && { set -x; die "failed to generate Canarytokens webhook secret"; }
    doas bastille cmd "$RUN" su -l bots -c \
        "umask 077; mkdir -p ~/.tok && printf '%s\n' '$_csec' > ~/.tok/canary && chmod 600 ~/.tok/canary"
    unset _csec
    set -x
    log "Generated Canarytokens webhook secret (inspect with: doas bastille cmd $RUN cat /home/bots/.tok/canary)"
fi

# Persist runtime settings in rc.conf inside the run jail.
_prev_ntfy=$(doas bastille sysrc "$RUN" -n bots_ntfy_topic 2>/dev/null || true)
doas bastille sysrc "$RUN" bots_listen="$BOTS_LISTEN" >/dev/null
doas bastille sysrc "$RUN" bots_public_url="$PUBLIC_URL" >/dev/null
doas bastille sysrc "$RUN" bots_site_title="$SITE_TITLE" >/dev/null
doas bastille sysrc "$RUN" bots_ntfy_topic="$NTFY_TOPIC" >/dev/null
if [ "$_prev_ntfy" != "$NTFY_TOPIC" ]; then
    NEEDS_BOTS_RESTART=1
fi

# Stage rc.d/bots and only trigger restart when changed.
log "Staging rc.d/bots"
doas bastille cmd "$RUN" tee /usr/local/etc/rc.d/bots.new >/dev/null <<'EOF'
#!/bin/sh

# PROVIDE: bots
# REQUIRE: LOGIN DAEMON NETWORKING
# KEYWORD: shutdown

. /etc/rc.subr

name="bots"
rcvar="bots_enable"

load_rc_config $name

: "${bots_enable:=NO}"
: "${bots_listen:=:8090}"
: "${bots_db:=/var/db/bots/master.db}"
: "${bots_public_url:=https://bots.atomdrift.org}"
: "${bots_site_title:=bots.atomdrift.org}"
: "${bots_tokens_file:=/home/bots/.tok/bots}"
: "${bots_ntfy_topic:=}"
: "${bots_extra_args:=}"

pidfile="/var/run/${name}.pid"
bots_log="/var/log/${name}.log"
command="/usr/sbin/daemon"

bots_args="--listen=${bots_listen} --db=${bots_db} --public-url=${bots_public_url} --site-title=${bots_site_title} --tokens-file=${bots_tokens_file}"
if [ -n "${bots_ntfy_topic}" ]; then
    bots_args="${bots_args} --ntfy-topic=${bots_ntfy_topic}"
fi
if [ -s /home/bots/.tok/ntfy ]; then
    bots_args="${bots_args} --ntfy-token-file=/home/bots/.tok/ntfy"
fi
if [ -s /home/bots/.tok/canary ]; then
    bots_args="${bots_args} --canary-webhook-secret-file=/home/bots/.tok/canary"
fi
if [ -n "${bots_extra_args}" ]; then
    bots_args="${bots_args} ${bots_extra_args}"
fi

command_args="-c -f -P ${pidfile} -S -R 5 -o ${bots_log} -u bots -- /usr/bin/env HOME=/home/bots /usr/local/bin/confusshion-master ${bots_args}"

run_rc_command "$1"
EOF

if doas bastille cmd "$RUN" cmp -s /usr/local/etc/rc.d/bots.new /usr/local/etc/rc.d/bots 2>/dev/null; then
    log "rc.d/bots unchanged"
    doas bastille cmd "$RUN" rm -f /usr/local/etc/rc.d/bots.new
else
    log "rc.d/bots changed — will restart"
    doas bastille cmd "$RUN" mv -f /usr/local/etc/rc.d/bots.new /usr/local/etc/rc.d/bots
    doas bastille cmd "$RUN" chmod 755 /usr/local/etc/rc.d/bots
    NEEDS_BOTS_RESTART=1
fi
doas bastille sysrc "$RUN" bots_enable=YES >/dev/null

# --- Stage and swap binary ---
log "Staging confusshion-master binary from $BUILD -> $RUN"
doas bastille jcp "$BUILD" /home/bots/confuSSHion/out/confusshion-master "$RUN" /usr/local/bin/confusshion-master.new
doas bastille cmd "$RUN" chown root:wheel /usr/local/bin/confusshion-master.new
doas bastille cmd "$RUN" chmod 755 /usr/local/bin/confusshion-master.new

if doas bastille cmd "$RUN" cmp -s /usr/local/bin/confusshion-master.new /usr/local/bin/confusshion-master 2>/dev/null; then
    log "Binary unchanged — leaving running service alone"
    doas bastille cmd "$RUN" rm -f /usr/local/bin/confusshion-master.new
else
    log "Binary changed — will restart"
    doas bastille cmd "$RUN" mv -f /usr/local/bin/confusshion-master.new /usr/local/bin/confusshion-master
    NEEDS_BOTS_RESTART=1
fi

if [ "$NEEDS_BOTS_RESTART" = 1 ] || ! doas bastille cmd "$RUN" service bots status >/dev/null 2>&1; then
    log "Restarting bots service in $RUN"
    doas bastille service "$RUN" bots restart
fi

# Health check inside the run jail.
HEALTH_PORT="${BOTS_LISTEN##*:}"
log "Waiting for http://127.0.0.1:${HEALTH_PORT}/healthz in $RUN"
deadline=$(( $(date +%s) + 30 ))
until doas bastille cmd "$RUN" sh -c "fetch -qo - http://127.0.0.1:${HEALTH_PORT}/healthz >/dev/null 2>&1 || curl -fsS http://127.0.0.1:${HEALTH_PORT}/healthz >/dev/null 2>&1"; do
    if [ "$(date +%s)" -gt "$deadline" ]; then
        die "bots failed health check on port ${HEALTH_PORT} (check: doas bastille cmd $RUN tail -n 50 /var/log/bots.log)"
    fi
    sleep 1
done
log "bots service is healthy on port ${HEALTH_PORT}"

log "Deployment complete"
