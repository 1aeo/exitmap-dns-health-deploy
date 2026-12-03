#!/usr/bin/env bash
# Tests for backup coordination, rclone filters/error propagation, pruning,
# Tor temp cleanup, and log maintenance in exitmap-dns-health-deploy.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$SCRIPT_DIR")"

WORK=$(mktemp -d "${TMPDIR:-/tmp}/exitmap-maint-test.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

TESTS_PASSED=0
TESTS_FAILED=0

pass() {
    TESTS_PASSED=$((TESTS_PASSED + 1))
    echo "PASS: $1"
}

fail() {
    TESTS_FAILED=$((TESTS_FAILED + 1))
    echo "FAIL: $1" >&2
    if [[ $# -gt 1 ]]; then
        echo "  Detail: $2" >&2
    fi
}

make_sandbox() {
    local name=$1
    local box="$WORK/$name"
    mkdir -p "$box/scripts" "$box/logs" "$box/backups" "$box/public" "$box/tmp" "$box/bin"
    cp "$REPO_DIR/scripts/common.sh" \
       "$REPO_DIR/scripts/upload-common.sh" \
       "$REPO_DIR/scripts/upload-do.sh" \
       "$REPO_DIR/scripts/upload-r2.sh" \
       "$REPO_DIR/scripts/prune-backups.sh" \
       "$REPO_DIR/scripts/run-dns-validation.sh" \
       "$box/scripts/"
    chmod +x "$box/scripts"/*.sh

    cat > "$box/bin/rclone" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
cmd="${1:-}"
shift || true

echo "rclone $cmd $*" >> "${MOCK_RCLONE_LOG:?}"

case "$cmd" in
    listremotes)
        printf 'exitmap-r2:\nexitmap-spaces:\n'
        ;;
    config)
        exit 0
        ;;
    lsf)
        if [[ "${MOCK_R2_LSF_FAIL:-0}" == "1" ]]; then
            echo "mock lsf error" >&2
            exit 1
        fi
        printf '%b' "${MOCK_R2_BACKUPS:-}"
        ;;
    purge)
        target="${1:-}"
        if [[ "${MOCK_R2_PURGE_FAIL:-0}" == "1" ]] || [[ -n "${MOCK_R2_PURGE_FAIL_TARGET:-}" && "$target" == *"$MOCK_R2_PURGE_FAIL_TARGET"* ]]; then
            echo "mock purge error on $target" >&2
            exit 1
        fi
        ;;
    sync)
        src="${1:-}"
        dst="${2:-}"
        # Emit >10 lines to verify no SIGPIPE failure under pipefail
        for i in $(seq 1 15); do
            echo "Transferred line $i: $src -> $dst"
        done
        if [[ "$dst" == *"/_backups/"* ]]; then
            if [[ "${MOCK_FAIL_REMOTE:-0}" == "1" ]]; then
                echo "mock remote backup failure" >&2
                exit 1
            fi
        elif [[ "$dst" == *"/backups/backup-"* ]]; then
            if [[ "${MOCK_SLEEP_LOCAL:-0}" != "0" ]]; then
                sleep "${MOCK_SLEEP_LOCAL}"
            fi
            if [[ "${MOCK_FAIL_LOCAL:-0}" == "1" ]]; then
                mkdir -p "$dst"
                echo "partial" > "$dst/partial.json"
                echo "mock local backup failure" >&2
                exit 1
            fi
            mkdir -p "$dst"
            echo "{}" > "$dst/synced.json"
        else
            if [[ "${MOCK_FAIL_UPLOAD:-0}" == "1" ]]; then
                echo "mock live upload failure" >&2
                exit 1
            fi
        fi
        ;;
    copyto)
        if [[ "${MOCK_FAIL_UPLOAD:-0}" == "1" ]]; then
            echo "mock copyto failure" >&2
            exit 1
        fi
        echo "Transferred file $1 -> $2"
        ;;
esac
EOF
    chmod +x "$box/bin/rclone"
    echo "$box"
}

set_age_hours() {
    local target=$1
    local hours=$2
    python3 -c '
import os, sys, time
path, hrs = sys.argv[1], float(sys.argv[2])
t = time.time() - hrs * 3600.0
os.utime(path, (t, t))
' "$target" "$hours"
}

get_mode() {
    local target=$1
    local mode=""
    if mode=$(stat -c '%a' "$target" 2>/dev/null); then
        echo "$mode"
    else
        mode=$(stat -f '%Mp%Lp' "$target" 2>/dev/null)
        echo "${mode#0}"
    fi
}

test_do_uploads_single_local_backup() {
    local box
    box=$(make_sandbox "do_uploads")
    echo '{"ok":true}' > "$box/public/latest.json"
    cat > "$box/config.env" <<EOF
RCLONE_PATH=$box/bin/rclone
DO_ENABLED=true
R2_ENABLED=true
DO_SPACES_BUCKET=test-do
DO_SPACES_KEY=k
DO_SPACES_SECRET=s
R2_BUCKET=test-r2
R2_ACCESS_KEY_ID=k
R2_SECRET_ACCESS_KEY=s
CLOUDFLARE_ACCOUNT_ID=acct
OUTPUT_DIR=$box/public
BACKUP_DIR=$box/backups
LOG_DIR=$box/logs
TMP_DIR=$box/tmp
EOF
    chmod 600 "$box/config.env"

    local rclone_log="$box/logs/rclone.log"
    # shellcheck disable=SC2016
    env EXITMAP_TEST_MODE=1 MOCK_RCLONE_LOG="$rclone_log" bash -c '
        source "$1"
        do_uploads
    ' _ "$box/scripts/run-dns-validation.sh" > "$box/logs/do_uploads.out" 2>&1

    local local_dirs=()
    shopt -s nullglob
    local_dirs=("$box/backups"/backup-*)
    shopt -u nullglob

    local local_syncs
    local_syncs=$(grep -c "/backups/backup-" "$rclone_log" || true)
    local remote_do remote_r2
    remote_do=$(grep -c "exitmap-spaces:test-do/_backups/" "$rclone_log" || true)
    remote_r2=$(grep -c "exitmap-r2:test-r2/_backups/" "$rclone_log" || true)

    if [[ ${#local_dirs[@]} -eq 1 && "$local_syncs" -eq 1 && "$remote_do" -eq 1 && "$remote_r2" -eq 1 ]]; then
        pass "do_uploads takes 1 local backup (R2) and updates both remote backups"
    else
        fail "do_uploads combined R2+DO" "dirs=${#local_dirs[@]} local_syncs=$local_syncs remote_do=$remote_do remote_r2=$remote_r2"
        return
    fi

    # Verify DO-only still takes a local backup on next fresh marker state
    rm -rf "$box/backups"/backup-* "$box/logs/last-local-backup-date" "$rclone_log"
    sed 's/R2_ENABLED=true/R2_ENABLED=false/' "$box/config.env" > "$box/config.env.tmp"
    mv "$box/config.env.tmp" "$box/config.env"
    chmod 600 "$box/config.env"

    # shellcheck disable=SC2016
    env EXITMAP_TEST_MODE=1 MOCK_RCLONE_LOG="$rclone_log" bash -c '
        source "$1"
        do_uploads
    ' _ "$box/scripts/run-dns-validation.sh" > "$box/logs/do_only.out" 2>&1

    local list_out
    list_out=$(MOCK_RCLONE_LOG="$rclone_log" "$box/scripts/upload-do.sh" --list-backups 2>&1)
    if [[ "$list_out" == *"Last local: "* && "$list_out" != *"Last local: never"* ]]; then
        pass "upload-do --list-backups reads unified last-local-backup-date marker"
    else
        fail "upload-do --list-backups" "got: $list_out"
        return
    fi

    shopt -s nullglob
    local_dirs=("$box/backups"/backup-*)
    shopt -u nullglob
    if [[ ${#local_dirs[@]} -eq 1 ]] && grep -q "exitmap-spaces:test-do" "$rclone_log"; then
        pass "do_uploads takes local backup from DO when R2_ENABLED=false"
    else
        fail "do_uploads DO-only" "dirs=${#local_dirs[@]}"
        return
    fi

    # Verify DO falls back to local backup when R2 fails pre-checks (missing R2_BUCKET/creds)
    rm -rf "$box/backups"/backup-* "$box/logs/last-local-backup-date" "$rclone_log"
    sed -e 's/R2_ENABLED=false/R2_ENABLED=true/' -e '/R2_ACCESS_KEY_ID/d' "$box/config.env" > "$box/config.env.tmp"
    mv "$box/config.env.tmp" "$box/config.env"
    chmod 600 "$box/config.env"

    # shellcheck disable=SC2016
    env EXITMAP_TEST_MODE=1 MOCK_RCLONE_LOG="$rclone_log" bash -c '
        source "$1"
        do_uploads
    ' _ "$box/scripts/run-dns-validation.sh" > "$box/logs/do_fallback.out" 2>&1

    shopt -s nullglob
    local_dirs=("$box/backups"/backup-*)
    shopt -u nullglob
    local do_local_syncs do_backup_line do_live_line
    do_local_syncs=$(grep -c "sync exitmap-spaces:test-do .*/backups/backup-" "$rclone_log" || true)
    do_backup_line=$(grep -nE 'sync exitmap-spaces:test-do .*/backups/backup-' "$rclone_log" | head -n 1 | cut -d: -f1 || true)
    do_live_line=$(grep -nE "sync $box/public exitmap-spaces:test-do " "$rclone_log" | head -n 1 | cut -d: -f1 || true)
    if [[ ${#local_dirs[@]} -eq 1 && "$do_local_syncs" -eq 1 && -f "$box/logs/last-local-backup-date" && \
          -n "$do_backup_line" && -n "$do_live_line" && "$do_backup_line" -lt "$do_live_line" ]]; then
        pass "do_uploads falls back to pre-upload DO local backup when R2 fails pre-checks"
    else
        fail "do_uploads R2 pre-check failure fallback" "dirs=${#local_dirs[@]} do_local_syncs=$do_local_syncs b=$do_backup_line l=$do_live_line"
        return
    fi

    # Regression check: --local-backup-only returns non-zero on failure and rejects file args
    rm -rf "$box/backups"/backup-* "$box/logs/last-local-backup-date"
    local lb_rc=0
    MOCK_RCLONE_LOG="$rclone_log" MOCK_FAIL_LOCAL=1 "$box/scripts/upload-do.sh" --local-backup-only >/dev/null 2>&1 || lb_rc=$?
    if [[ $lb_rc -eq 0 ]]; then
        fail "upload-do --local-backup-only failure exit code" "expected non-zero exit"
        return
    fi
    lb_rc=0
    "$box/scripts/upload-do.sh" --local-backup-only "$box/public/latest.json" >/dev/null 2>&1 || lb_rc=$?
    if [[ $lb_rc -ne 2 ]]; then
        fail "upload-do --local-backup-only rejects file argument" "expected exit 2, got $lb_rc"
        return
    fi
    pass "upload-do --local-backup-only propagates backup failure and rejects file arguments"
}

test_parallel_flock_dedup() {
    local box
    box=$(make_sandbox "parallel_flock")
    echo '{"ok":true}' > "$box/public/latest.json"
    cat > "$box/config.env" <<EOF
RCLONE_PATH=$box/bin/rclone
DO_SPACES_BUCKET=test-do
DO_SPACES_KEY=k
DO_SPACES_SECRET=s
R2_BUCKET=test-r2
R2_ACCESS_KEY_ID=k
R2_SECRET_ACCESS_KEY=s
CLOUDFLARE_ACCOUNT_ID=acct
OUTPUT_DIR=$box/public
BACKUP_DIR=$box/backups
LOG_DIR=$box/logs
EOF
    chmod 600 "$box/config.env"

    local rclone_log="$box/logs/rclone.log"
    MOCK_RCLONE_LOG="$rclone_log" MOCK_SLEEP_LOCAL=0.4 "$box/scripts/upload-r2.sh" > "$box/logs/r2.out" 2>&1 &
    local p1=$!
    MOCK_RCLONE_LOG="$rclone_log" MOCK_SLEEP_LOCAL=0.4 "$box/scripts/upload-do.sh" > "$box/logs/do.out" 2>&1 &
    local p2=$!
    local rc1=0 rc2=0
    wait "$p1" || rc1=$?
    wait "$p2" || rc2=$?
    if [[ $rc1 -ne 0 || $rc2 -ne 0 ]]; then
        fail "parallel flock dedup exit status" "rc1=$rc1 rc2=$rc2"
        return
    fi

    local local_dirs=()
    shopt -s nullglob
    local_dirs=("$box/backups"/backup-*)
    shopt -u nullglob
    local local_syncs
    local_syncs=$(grep -c "/backups/backup-" "$rclone_log" || true)

    if [[ ${#local_dirs[@]} -eq 1 && "$local_syncs" -eq 1 && -f "$box/logs/last-local-backup-date" ]]; then
        pass "parallel upload-r2 + upload-do without --no-local-backup still runs 1 local backup via flock + shared marker"
    else
        fail "parallel flock dedup" "dirs=${#local_dirs[@]} local_syncs=$local_syncs"
    fi
}

test_failure_cleanup_and_rclone_filters() {
    local box
    box=$(make_sandbox "failures_filters")
    echo '{"ok":true}' > "$box/public/latest.json"
    cat > "$box/config.env" <<EOF
RCLONE_PATH=$box/bin/rclone
R2_BUCKET=test-r2
R2_ACCESS_KEY_ID=k
R2_SECRET_ACCESS_KEY=s
CLOUDFLARE_ACCOUNT_ID=acct
OUTPUT_DIR=$box/public
BACKUP_DIR=$box/backups
LOG_DIR=$box/logs
EOF
    chmod 600 "$box/config.env"

    local rclone_log="$box/logs/rclone.log"

    # 1. Local and remote backup failures must NOT write markers and must remove .tmp.*
    MOCK_RCLONE_LOG="$rclone_log" MOCK_FAIL_LOCAL=1 MOCK_FAIL_REMOTE=1 \
        "$box/scripts/upload-r2.sh" > "$box/logs/fail_backup.out" 2>&1

    local leftover=()
    shopt -s nullglob
    leftover=("$box/backups"/backup-*)
    shopt -u nullglob

    if [[ ${#leftover[@]} -eq 0 && ! -f "$box/logs/last-local-backup-date" && ! -f "$box/logs/last-r2-backup-date" ]]; then
        pass "failed local/remote backups clean .tmp.* staging and leave markers unwritten"
    else
        fail "failed backup cleanup" "leftover=${#leftover[@]}"
        return
    fi

    # 2. Live upload must use ordered --filter rules (no mixed --include/--exclude)
    local upload_sync_line
    upload_sync_line=$(grep "rclone sync $box/public exitmap-r2:test-r2 " "$rclone_log" || true)
    if [[ "$upload_sync_line" == *"--filter - _backups/** --filter - index.html --filter + *.json --filter + archives/*.tar.gz --filter - *"* ]] && \
       [[ "$upload_sync_line" != *"--include"* && "$upload_sync_line" != *"--exclude"* ]]; then
        pass "do_upload uses ordered --filter flags without mixed --include/--exclude"
    else
        fail "do_upload --filter flags" "got line: $upload_sync_line"
        return
    fi

    # 3. Failed do_upload must exit non-zero despite >10 lines of rclone output
    if MOCK_RCLONE_LOG="$rclone_log" MOCK_FAIL_UPLOAD=1 "$box/scripts/upload-r2.sh" > "$box/logs/fail_upload.out" 2>&1; then
        fail "do_upload failure exit code" "expected non-zero exit"
    else
        pass "do_upload propagates non-zero exit code without SIGPIPE masking"
    fi
}

test_prune_backups() {
    local box
    box=$(make_sandbox "prune")
    cat > "$box/config.env" <<EOF
RCLONE_PATH=$box/bin/rclone
R2_BUCKET=test-r2
BACKUP_DIR=$box/backups
KEEP_BACKUPS=99
EOF
    chmod 600 "$box/config.env"

    # Create 10 local complete backups (01..10), 1 fresh .tmp, 1 stale .tmp (>24h)
    for d in $(seq -w 1 10); do
        mkdir -p "$box/backups/backup-2026-11-${d}_000501"
    done
    mkdir -p "$box/backups/backup-2026-11-11_000501.tmp.123"
    mkdir -p "$box/backups/backup-2026-11-01_000501.tmp.999"
    set_age_hours "$box/backups/backup-2026-11-01_000501.tmp.999" 30

    local r2_list=""
    for d in $(seq -w 1 8); do
        r2_list="${r2_list}2026-11-${d}_000501/\n"
    done

    local rclone_log="$box/logs/rclone.log"

    # Validation fail-closed tests
    local rc=0
    KEEP_BACKUPS=0 "$box/scripts/prune-backups.sh" >/dev/null 2>&1 || rc=$?
    if [[ $rc -eq 2 ]]; then
        pass "prune-backups rejects invalid KEEP_BACKUPS=0 with exit 2"
    else
        fail "prune-backups invalid KEEP_BACKUPS" "expected exit 2, got $rc"
        return
    fi

    rc=0
    LOCAL_KEEP_BACKUPS=abc "$box/scripts/prune-backups.sh" >/dev/null 2>&1 || rc=$?
    if [[ $rc -eq 2 ]]; then
        pass "prune-backups rejects non-numeric LOCAL_KEEP_BACKUPS with exit 2"
    else
        fail "prune-backups invalid LOCAL_KEEP_BACKUPS" "expected exit 2, got $rc"
        return
    fi

    # Safety buffer: 8 R2 backups with KEEP_BACKUPS=6 (threshold=8) must skip R2 purge;
    # 10 local backups with LOCAL_KEEP_BACKUPS=8 (threshold=10) must skip local purge;
    # --dry-run must preserve even stale .tmp.
    MOCK_RCLONE_LOG="$rclone_log" MOCK_R2_BACKUPS="$r2_list" KEEP_BACKUPS=6 LOCAL_KEEP_BACKUPS=8 \
        "$box/scripts/prune-backups.sh" --dry-run > "$box/logs/prune_dry.out" 2>&1
    if [[ -d "$box/backups/backup-2026-11-01_000501" && -d "$box/backups/backup-2026-11-01_000501.tmp.999" ]] && \
       ! grep -q "rclone purge" "$rclone_log"; then
        pass "prune-backups honors safety buffer (+2) and --dry-run"
    else
        fail "prune-backups safety buffer / dry-run"
        return
    fi

    # Env overrides beat config.env (KEEP_BACKUPS=99), independent LOCAL_KEEP_BACKUPS=4 vs KEEP_BACKUPS=3
    MOCK_RCLONE_LOG="$rclone_log" MOCK_R2_BACKUPS="$r2_list" KEEP_BACKUPS=3 LOCAL_KEEP_BACKUPS=4 \
        "$box/scripts/prune-backups.sh" > "$box/logs/prune_real.out" 2>&1

    local remaining_local=()
    shopt -s nullglob
    remaining_local=("$box/backups"/backup-2026-11-*_000501)
    shopt -u nullglob
    local r2_purges
    r2_purges=$(grep -c "rclone purge exitmap-r2:test-r2/_backups/" "$rclone_log" || true)

    if [[ ${#remaining_local[@]} -eq 4 ]] && \
       [[ -d "$box/backups/backup-2026-11-10_000501" ]] && \
       [[ -d "$box/backups/backup-2026-11-07_000501" ]] && \
       [[ ! -d "$box/backups/backup-2026-11-06_000501" ]] && \
       [[ -d "$box/backups/backup-2026-11-11_000501.tmp.123" ]] && \
       [[ ! -d "$box/backups/backup-2026-11-01_000501.tmp.999" ]] && \
       [[ "$r2_purges" -eq 5 ]]; then
        pass "prune-backups overrides config.env, enforces LOCAL_KEEP_BACKUPS & KEEP_BACKUPS independently, keeps fresh .tmp.*, removes stale .tmp.*"
    else
        fail "prune-backups pruning counts" "local=${#remaining_local[@]} r2_purges=$r2_purges"
        return
    fi

    # R2 listing failure must return non-zero
    if MOCK_RCLONE_LOG="$rclone_log" MOCK_R2_LSF_FAIL=1 KEEP_BACKUPS=3 LOCAL_KEEP_BACKUPS=4 \
        "$box/scripts/prune-backups.sh" >/dev/null 2>&1; then
        fail "prune-backups R2 error propagation" "expected non-zero exit"
    else
        pass "prune-backups exits non-zero when R2 listing fails"
    fi
}

test_log_maintenance_and_tor_cleanup() {
    local box
    box=$(make_sandbox "logs_tor")
    cat > "$box/config.env" <<EOF
OUTPUT_DIR=$box/public
LOG_DIR=$box/logs
TMP_DIR=$box/tmp
LOG_COMPRESS_DAYS=30
CRON_LOG_MAX_BYTES=64
CRON_LOG_ARCHIVES=2
EOF
    chmod 600 "$box/config.env"

    echo "old validation output" > "$box/logs/validation_2026-09-01_00-05-01.log"
    echo "recent validation output" > "$box/logs/validation_2026-11-20_00-05-01.log"
    set_age_hours "$box/logs/validation_2026-09-01_00-05-01.log" $((35 * 24))

    # Populate cron.log and prune.log (>64 bytes) and hold an open FD pointing at cron.log's inode
    printf '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef_initial\n' > "$box/logs/cron.log"
    printf '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef_prune\n' > "$box/logs/prune.log"
    printf 'existing archive 1' | gzip -c > "$box/logs/cron.log.1.gz"
    exec 8>>"$box/logs/cron.log"

    # Populate tor_cache and per-wave / stale tor dirs
    mkdir -p "$box/tmp/tor_cache" "$box/tmp/exitmap_tor_w1_1" "$box/tmp/exitmap_tor_w20_4" "$box/tmp/exitmap_tor_99"
    echo "consensus" > "$box/tmp/tor_cache/cached-consensus"
    echo "dup" > "$box/tmp/exitmap_tor_w20_4/cached-consensus"
    echo "stale" > "$box/tmp/exitmap_tor_99/cached-consensus"
    set_age_hours "$box/tmp/exitmap_tor_99" 30

    # shellcheck disable=SC2016
    env EXITMAP_TEST_MODE=1 bash -c '
        source "$1"
        touch "$UNIFIED_LOG"
        maintain_logs
        cleanup_all
    ' _ "$box/scripts/run-dns-validation.sh" > "$box/logs/maint.out" 2>&1

    # Write after rotation through the already-open cron FD
    echo "post-rotation-line" >&8
    exec 8>&-

    local archived1_content
    archived1_content=$(gzip -dc "$box/logs/cron.log.1.gz" 2>/dev/null || true)

    if [[ -f "$box/logs/validation_2026-09-01_00-05-01.log.gz" ]] && \
       [[ ! -f "$box/logs/validation_2026-09-01_00-05-01.log" ]] && \
       gzip -t "$box/logs/validation_2026-09-01_00-05-01.log.gz" && \
       [[ -f "$box/logs/validation_2026-11-20_00-05-01.log" ]]; then
        pass "maintain_logs losslessly compresses validation_*.log older than LOG_COMPRESS_DAYS"
    else
        fail "maintain_logs validation_*.log compression"
        return
    fi

    if [[ -f "$box/logs/cron.log.2.gz" && -f "$box/logs/cron.log.1.gz" && ! -f "$box/logs/cron.log.3.gz" ]] && \
       [[ -f "$box/logs/prune.log.1.gz" ]] && \
       [[ "$archived1_content" == *"_initial"* ]] && \
       [[ "$(cat "$box/logs/cron.log")" == "post-rotation-line" ]]; then
        pass "maintain_logs rotates cron.log & prune.log via copy-truncate preserving open cron FD and max archives"
    else
        fail "maintain_logs copy-truncate rotation" "cron.log=$(cat "$box/logs/cron.log" 2>/dev/null || true)"
        return
    fi

    if [[ ! -d "$box/tmp/exitmap_tor_w1_1" && ! -d "$box/tmp/exitmap_tor_w20_4" && ! -d "$box/tmp/exitmap_tor_99" ]] && \
       [[ -f "$box/tmp/tor_cache/cached-consensus" ]]; then
        pass "cleanup_all removes per-wave and stale exitmap_tor_* dirs while preserving tor_cache"
    else
        fail "cleanup_all wave/stale tor cleanup"
        return
    fi

    # Regression check: TMP_DIR named exitmap_tor_* must NEVER delete itself (requires -mindepth 1)
    local self_box="$WORK/exitmap_tor_self_tmp"
    mkdir -p "$self_box/sub"
    set_age_hours "$self_box" 30
    # shellcheck disable=SC2016
    env EXITMAP_TEST_MODE=1 TMP_DIR="$self_box" LOG_DIR="$box/logs" OUTPUT_DIR="$box/public" bash -c '
        source "$1"
        cleanup_all
    ' _ "$box/scripts/run-dns-validation.sh" >/dev/null 2>&1
    if [[ -d "$self_box" ]]; then
        pass "cleanup_all preserves TMP_DIR itself when basename matches exitmap_tor_*"
    else
        fail "cleanup_all -mindepth 1 self-deletion guard" "TMP_DIR $self_box was deleted"
        return
    fi

    # Regression check: validate_config_values rejects 0 and leading-zero cron log settings
    for bad_cfg in "CRON_LOG_MAX_BYTES=0" "CRON_LOG_MAX_BYTES=008388608" "CRON_LOG_ARCHIVES=0" "KEEP_BACKUPS=0"; do
        local var_name="${bad_cfg%%=*}"
        local val_err
        # shellcheck disable=SC2016
        if val_err=$(bash -c '
            source "$1"
            export "$2"
            validate_config_values
        ' _ "$box/scripts/common.sh" "$bad_cfg" 2>&1); then
            fail "validate_config_values $bad_cfg" "expected validation failure"
            return
        fi
        if [[ "$val_err" != *"$var_name"* ]]; then
            fail "validate_config_values $bad_cfg error text" "got: $val_err"
            return
        fi
    done
    pass "validate_config_values rejects zero and leading-zero positive-integer settings by name"

    # Regression check: failed gzip in rotate_log_copytruncate preserves original log and archive
    local fail_bin="$box/fail-gzip-bin"
    mkdir -p "$fail_bin"
    printf '#!/usr/bin/env bash\nexit 1\n' > "$fail_bin/gzip"
    chmod +x "$fail_bin/gzip"
    printf '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef_keep_intact\n' > "$box/logs/keep.log"
    # shellcheck disable=SC2016
    PATH="$fail_bin:$PATH" env EXITMAP_TEST_MODE=1 bash -c '
        source "$1"
        rotate_log_copytruncate "$2" 64 2
    ' _ "$box/scripts/run-dns-validation.sh" "$box/logs/keep.log" >/dev/null 2>&1
    if grep -q "_keep_intact" "$box/logs/keep.log"; then
        pass "rotate_log_copytruncate preserves original log intact when gzip fails"
    else
        fail "rotate_log_copytruncate gzip failure preservation"
    fi
}

test_bootstrap_and_failure_hardening() {
    local box
    box=$(make_sandbox "hardening")

    # 1. prepare_tor_dir enforces 700 on non-sticky parent dirs and preserves sticky dirs
    local nonsticky_parent="$box/nonsticky"
    local sticky_parent="$box/sticky"
    mkdir -p "$nonsticky_parent" "$sticky_parent"
    chmod 775 "$nonsticky_parent"
    chmod 1777 "$sticky_parent"
    # shellcheck disable=SC2016
    env EXITMAP_TEST_MODE=1 bash -c '
        source "$1"
        prepare_tor_dir "$2/tor1"
        prepare_tor_dir "$3/tor2"
    ' _ "$box/scripts/run-dns-validation.sh" "$nonsticky_parent" "$sticky_parent" >/dev/null 2>&1
    if [[ "$(get_mode "$nonsticky_parent")" == "700" ]] && [[ "$(get_mode "$nonsticky_parent/tor1")" == "700" ]] && [[ "$(get_mode "$sticky_parent")" == "1777" ]]; then
        pass "prepare_tor_dir enforces 700 on non-sticky parents and preserves sticky parents"
    else
        fail "prepare_tor_dir parent perms" "nonsticky=$(get_mode "$nonsticky_parent") sticky=$(get_mode "$sticky_parent")"
        return
    fi

    # 2. wait_for_bootstrap fails fast on exited/zombie PID and returns 0 if log already shows start
    local rc_fast=0
    local start_ts end_ts
    start_ts=$(date +%s)
    # shellcheck disable=SC2016
    env EXITMAP_TEST_MODE=1 TOR_PROGRESS_CHECK_INTERVAL=1 TOR_BOOTSTRAP_TIMEOUT=30 bash -c '
        source "$1"
        LOG_DIR="$2/logs"
        UNIFIED_LOG="$LOG_DIR/test.log"
        : > "$2/logs/dead.log"
        bash -c "exit 1" &
        dead_pid=$!
        wait_for_bootstrap "$2/logs/dead.log" "DeadInst" "$2/tor_unused" "$dead_pid"
        rc=$?
        wait "$dead_pid" 2>/dev/null || true
        exit $rc
    ' _ "$box/scripts/run-dns-validation.sh" "$box" >/dev/null 2>&1 || rc_fast=$?
    end_ts=$(date +%s)
    if [[ $rc_fast -ne 0 ]] && [[ $((end_ts - start_ts)) -lt 5 ]]; then
        pass "wait_for_bootstrap fails fast on exited/zombie child PID"
    else
        fail "wait_for_bootstrap fail-fast" "rc=$rc_fast elapsed=$((end_ts - start_ts))s"
        return
    fi

    local rc_ok=0
    # shellcheck disable=SC2016
    env EXITMAP_TEST_MODE=1 TOR_PROGRESS_CHECK_INTERVAL=1 TOR_BOOTSTRAP_TIMEOUT=30 bash -c '
        source "$1"
        LOG_DIR="$2/logs"
        UNIFIED_LOG="$LOG_DIR/test.log"
        echo "2026-11-28 00:00:01 exitmap [INFO] Successfully started Tor process (PID=1234)." > "$2/logs/ok.log"
        bash -c "exit 0" &
        ok_pid=$!
        wait "$ok_pid" 2>/dev/null || true
        wait_for_bootstrap "$2/logs/ok.log" "OkInst" "$2/tor_ok" "$ok_pid"
    ' _ "$box/scripts/run-dns-validation.sh" "$box" >/dev/null 2>&1 || rc_ok=$?
    if [[ $rc_ok -eq 0 ]]; then
        pass "wait_for_bootstrap returns 0 when log shows Successfully started Tor before process exit"
    else
        fail "wait_for_bootstrap started-before-exit" "rc=$rc_ok"
        return
    fi

    # 3. run_cross_validate_waves skips do_uploads and exits non-zero when all waves fail
    local upload_marker="$box/upload_called"
    local rc_wave=0
    # shellcheck disable=SC2016
    env EXITMAP_TEST_MODE=1 bash -c '
        source "$1"
        TMP_DIR="$2/tmp"
        OUTPUT_DIR="$2/public"
        LOG_DIR="$2/logs"
        UNIFIED_LOG="$LOG_DIR/wave_fail.log"
        TIMESTAMP="2026-11-28_00-00-00"
        WAVE_BATCH_SIZE=1
        WAVE_MAX_RETRIES=1
        get_all_fingerprints() { printf "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n" > "$1"; }
        run_wave_with_retry() { return 1; }
        do_uploads() { touch "$3"; }
        run_cross_validate_waves 4
    ' _ "$box/scripts/run-dns-validation.sh" "$box" "$upload_marker" >/dev/null 2>&1 || rc_wave=$?
    if [[ $rc_wave -ne 0 && ! -e "$upload_marker" ]]; then
        pass "run_cross_validate_waves skips do_uploads and returns non-zero when all waves fail"
    else
        fail "run_cross_validate_waves failed-run upload guard" "rc=$rc_wave marker=$(ls -la "$upload_marker" 2>/dev/null || echo absent)"
        return
    fi

    # 4. SCAN_STALL_TIMEOUT default (360), env override, and validate_config_values checks
    local default_stall override_stall
    # shellcheck disable=SC2016
    default_stall=$(env EXITMAP_TEST_MODE=1 bash -c 'source "$1" >/dev/null; echo "$SCAN_STALL_TIMEOUT"' _ "$box/scripts/run-dns-validation.sh")
    # shellcheck disable=SC2016
    override_stall=$(env EXITMAP_TEST_MODE=1 SCAN_STALL_TIMEOUT=420 bash -c 'source "$1" >/dev/null; echo "$SCAN_STALL_TIMEOUT"' _ "$box/scripts/run-dns-validation.sh")
    if [[ "$default_stall" != "360" || "$override_stall" != "420" ]]; then
        fail "SCAN_STALL_TIMEOUT default/override" "default=$default_stall override=$override_stall"
        return
    fi
    for bad_cfg in "SCAN_STALL_TIMEOUT=0" "SCAN_STALL_TIMEOUT=abc"; do
        local val_err
        # shellcheck disable=SC2016
        if val_err=$(bash -c '
            source "$1"
            export "$2"
            validate_config_values
        ' _ "$box/scripts/common.sh" "$bad_cfg" 2>&1); then
            fail "validate_config_values $bad_cfg" "expected validation failure"
            return
        fi
        if [[ "$val_err" != *"SCAN_STALL_TIMEOUT"* ]]; then
            fail "validate_config_values $bad_cfg error text" "got: $val_err"
            return
        fi
    done
    pass "SCAN_STALL_TIMEOUT defaults to 360, honors override, and validates as positive integer"
}

make_runner_sandbox() {
    local name=$1
    local box
    box=$(make_sandbox "$name")
    mkdir -p "$box/exitmap/bin"
    cp "$REPO_DIR/scripts/aggregate_results.py" "$box/scripts/" 2>/dev/null || true
    cp "$REPO_DIR/scripts/parse_exitmap_log.py" "$box/scripts/" 2>/dev/null || true

    # Portable setsid wrapper (creates a new session with PGID == PID)
    cat > "$box/bin/setsid" <<'EOF'
#!/usr/bin/env python3
import os, sys
os.setsid()
os.execvp(sys.argv[1], sys.argv[1:])
EOF
    chmod +x "$box/bin/setsid"

    # Portable GNU-like timeout wrapper supporting: timeout -s INT -k 2m <secs> <cmd...>
    cat > "$box/bin/timeout" <<'EOF'
#!/usr/bin/env python3
import os, signal, subprocess, sys, time

def parse_dur(val):
    if val.endswith('m'):
        return float(val[:-1]) * 60.0
    if val.endswith('s'):
        return float(val[:-1])
    return float(val)

args = sys.argv[1:]
sig = signal.SIGINT
kill_after = 2.0
while args and args[0].startswith('-'):
    flag = args.pop(0)
    if flag == '-s':
        sname = args.pop(0)
        sig = getattr(signal, 'SIG' + sname) if not sname.startswith('SIG') else getattr(signal, sname)
    elif flag == '-k':
        kill_after = parse_dur(args.pop(0))
if "MOCK_TIMEOUT_KILL_AFTER" in os.environ:
    kill_after = parse_dur(os.environ["MOCK_TIMEOUT_KILL_AFTER"])

timeout_sec = parse_dur(args.pop(0))
cmd = args

proc = subprocess.Popen(cmd)

def forward(signum, _frame):
    try:
        proc.send_signal(signum)
    except ProcessLookupError:
        pass

signal.signal(signal.SIGINT, forward)
signal.signal(signal.SIGTERM, forward)

deadline = time.monotonic() + timeout_sec
while True:
    rc = proc.poll()
    if rc is not None:
        sys.exit(rc)
    if time.monotonic() >= deadline:
        try:
            proc.send_signal(sig)
        except ProcessLookupError:
            pass
        k_deadline = time.monotonic() + kill_after
        while time.monotonic() < k_deadline:
            if proc.poll() is not None:
                sys.exit(124)
            time.sleep(0.05)
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        proc.wait()
        sys.exit(137)
    time.sleep(0.05)
EOF
    chmod +x "$box/bin/timeout"

    # Minimal mock exitmap script
    cat > "$box/exitmap/bin/exitmap" <<'EOF'
#!/usr/bin/env python3
import json, os, signal, sys, time

args = sys.argv[1:]
def get_arg(name):
    if name in args:
        i = args.index(name)
        return args[i + 1]
    return ""

tor_dir = get_arg("-t")
analysis_dir = get_arg("--analysis-dir")
exit_file = get_arg("--exit-file")
mode = os.environ.get("MOCK_EXITMAP_MODE", "success")
attempt_file = os.path.join(os.path.dirname(analysis_dir), f"attempts_{os.path.basename(tor_dir)}")
attempt = 1
if os.path.exists(attempt_file):
    attempt = int(open(attempt_file).read().strip()) + 1
with open(attempt_file, "w") as f:
    f.write(str(attempt))

# Simulate tor.pid + cached-* files inside tor_dir
tor_proc = None
if os.environ.get("MOCK_SPAWN_TOR_CHILD", "0") == "1":
    import subprocess
    # Detach child into its own session/PGID when requested so cleanup_instance's tor.pid kill is exercised
    tor_proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"],
        start_new_session=(os.environ.get("MOCK_DETACH_TOR_CHILD", "0") == "1"),
    )
    with open(os.path.join(tor_dir, "tor.pid"), "w") as f:
        f.write(str(tor_proc.pid))
    pid_record = os.environ.get("MOCK_TOR_PID_RECORD")
    if pid_record:
        with open(pid_record, "w") as f:
            f.write(str(tor_proc.pid) + "\n")
for cname in ("cached-consensus", "cached-descriptors", "cached-certs"):
    with open(os.path.join(tor_dir, cname), "w") as f:
        f.write(f"mock-{cname}\n")
with open(os.path.join(tor_dir, "lock"), "w") as f:
    f.write("lock")

if mode == "bootstrap_retry_then_success" and attempt == 1:
    print("Bootstrapped 25% (loading_descriptors)", flush=True)
    print("Couldn't launch Tor: mock error", flush=True)
    sys.exit(1)

if mode == "bootstrap_hang":
    print("Bootstrapped 10% (starting)", flush=True)
    def handle_sig(signum, _):
        with open(os.path.join(os.path.dirname(analysis_dir), "sig_received"), "w") as sf:
            sf.write(str(signum))
        if tor_proc:
            tor_proc.terminate()
        sys.exit(0)
    signal.signal(signal.SIGINT, handle_sig)
    time.sleep(30)
    sys.exit(0)

print("Bootstrapped 50% (loading_descriptors)", flush=True)
print("Successfully started Tor process (PID=1234).", flush=True)

if mode == "timeout_124":
    time.sleep(60)
    sys.exit(0)
elif mode == "timeout_137":
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    time.sleep(60)
    sys.exit(0)
elif mode == "fail_exit2":
    sys.exit(2)
elif mode == "zero_results":
    sys.exit(0)

# Success: write dnshealth json(s)
os.makedirs(analysis_dir, exist_ok=True)
fps = ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]
if exit_file and os.path.exists(exit_file):
    fps = [l.strip() for l in open(exit_file) if l.strip()]
for fp in fps:
    with open(os.path.join(analysis_dir, f"dnshealth_{fp}.json"), "w") as f:
        json.dump({"exit_fingerprint": fp, "status": "success"}, f)
if tor_proc:
    tor_proc.terminate()
sys.exit(0)
EOF
    chmod +x "$box/exitmap/bin/exitmap"
    echo "$box"
}

test_scan_timeout_and_config_validation() {
    local box
    box=$(make_runner_sandbox "scan_timeout_cfg")

    local default_timeout override_timeout
    # shellcheck disable=SC2016
    default_timeout=$(env EXITMAP_TEST_MODE=1 bash -c 'source "$1" >/dev/null; echo "$SCAN_TIMEOUT"' _ "$box/scripts/run-dns-validation.sh")
    # shellcheck disable=SC2016
    override_timeout=$(env EXITMAP_TEST_MODE=1 SCAN_TIMEOUT=1800 bash -c 'source "$1" >/dev/null; echo "$SCAN_TIMEOUT"' _ "$box/scripts/run-dns-validation.sh")
    if [[ "$default_timeout" != "2100" || "$override_timeout" != "1800" ]]; then
        fail "SCAN_TIMEOUT default/override" "default=$default_timeout override=$override_timeout"
        return
    fi

    for bad_cfg in "SCAN_TIMEOUT=0" "SCAN_TIMEOUT=0060" "SCAN_TIMEOUT=-10" "SCAN_TIMEOUT=abc"; do
        local val_err
        # shellcheck disable=SC2016
        if val_err=$(bash -c '
            source "$1"
            export "$2"
            validate_config_values
        ' _ "$box/scripts/common.sh" "$bad_cfg" 2>&1); then
            fail "validate_config_values $bad_cfg" "expected validation failure"
            return
        fi
        if [[ "$val_err" != *"SCAN_TIMEOUT"* ]]; then
            fail "validate_config_values $bad_cfg error text" "got: $val_err"
            return
        fi
    done

    # validate_config_values continues collecting errors instead of aborting on first ((errors++))
    local multi_err
    # shellcheck disable=SC2016
    multi_err=$(bash -c '
        source "$1"
        export SCAN_TIMEOUT=0 SCAN_STALL_TIMEOUT=0
        validate_config_values
    ' _ "$box/scripts/common.sh" 2>&1 || true)
    if [[ "$multi_err" != *"SCAN_STALL_TIMEOUT"* || "$multi_err" != *"SCAN_TIMEOUT"* ]]; then
        fail "validate_config_values multi-error reporting" "got: $multi_err"
        return
    fi

    # run-dns-validation.sh validate_runner_config & run_instance fail closed on SCAN_TIMEOUT=0
    local rc_cfg=0 rc_inst=0
    # shellcheck disable=SC2016
    env EXITMAP_TEST_MODE=1 SCAN_TIMEOUT=0 bash -c 'source "$1"; validate_runner_config' _ "$box/scripts/run-dns-validation.sh" >/dev/null 2>&1 || rc_cfg=$?
    # shellcheck disable=SC2016
    env EXITMAP_TEST_MODE=1 EXITMAP_DIR="$box/exitmap" SCAN_TIMEOUT=0 bash -c '
        source "$1"
        UNIFIED_LOG="$2/logs/test.log"
        run_instance "Inst" "$2/tmp/tor" "$2/tmp/an" "$2/logs/inst.log"
    ' _ "$box/scripts/run-dns-validation.sh" "$box" >/dev/null 2>&1 || rc_inst=$?
    if [[ $rc_cfg -eq 0 || $rc_inst -eq 0 ]]; then
        fail "runner fails closed on SCAN_TIMEOUT=0" "rc_cfg=$rc_cfg rc_inst=$rc_inst"
        return
    fi

    # validate_config warns on world-writable config.env on both Linux and macOS
    local perm_cfg="$box/insecure.env"
    touch "$perm_cfg"
    chmod 666 "$perm_cfg"
    local perm_warn
    # shellcheck disable=SC2016
    perm_warn=$(bash -c 'source "$1"; validate_config "$2"' _ "$box/scripts/common.sh" "$perm_cfg" 2>&1)
    if [[ "$perm_warn" != *"insecure permissions"* ]]; then
        fail "validate_config insecure permission warning" "got: $perm_warn"
        return
    fi

    pass "SCAN_TIMEOUT validates across common.sh and runner, and permission warnings work portably"
}

test_process_tree_and_cleanup_safety() {
    local box
    box=$(make_runner_sandbox "pgid_safety")

    # 1. cleanup_all must NOT kill its own PGID when cleaning a child sharing $$'s PGID
    local marker="$box/cleanup_finished"
    local sibling_killed="$box/sibling_alive"
    local outer_sib_pid=""
    (sleep 1; touch "$sibling_killed") &
    outer_sib_pid=$!
    local rc=0
    # shellcheck disable=SC2016
    env EXITMAP_TEST_MODE=1 PATH="$box/bin:$PATH" bash -c '
        source "$1"
        TMP_DIR="$2/tmp"
        LOG_DIR="$2/logs"
        OUTPUT_DIR="$2/public"
        UNIFIED_LOG="$LOG_DIR/pgid.log"
        LOCK_FILE="$TMP_DIR/lock.file"
        TOR_CACHE_DIR="$TMP_DIR/tor_cache"
        : > "$UNIFIED_LOG"

        # Direct child in same PGID that IS managed/owned by us
        sleep 30 &
        child_pid=$!
        register_pid "$child_pid"

        cleanup_all
        if kill -0 "$child_pid" 2>/dev/null; then
            exit 9
        fi
        touch "$3"
    ' _ "$box/scripts/run-dns-validation.sh" "$box" "$marker" >/dev/null 2>&1 || rc=$?
    wait "$outer_sib_pid" 2>/dev/null || true

    if [[ $rc -eq 0 && -f "$marker" && -f "$sibling_killed" ]]; then
        pass "cleanup_all kills direct child without signaling parent PGID"
    else
        fail "cleanup_all PGID safety" "rc=$rc marker=$(test -f "$marker" && echo yes || echo no) sib=$(test -f "$sibling_killed" && echo yes || echo no)"
        return
    fi

    # 2. stop_timeout_run handles orphan setsid PGID (leader exited) and sends SIGINT without zombie stall
    local orphan_pid_file="$box/orphan.pid"
    local orphan_killed=false
    # shellcheck disable=SC2016
    env EXITMAP_TEST_MODE=1 PATH="$box/bin:$PATH" bash -c '
        source "$1"
        setsid python3 -c "
import os, subprocess, sys, time
c = subprocess.Popen([sys.executable, \"-c\", \"import time; time.sleep(60)\"])
with open(sys.argv[1], \"w\") as f:
    f.write(f\"{os.getpgrp()} {c.pid}\n\")
" "$2" &
        leader_pid=$!
        wait "$leader_pid" 2>/dev/null || true
        read -r pgid child_pid < "$2" || true
        stop_timeout_run "$leader_pid"
        if kill -0 "$child_pid" 2>/dev/null; then
            kill -9 "$child_pid" 2>/dev/null || true
            exit 1
        fi
    ' _ "$box/scripts/run-dns-validation.sh" "$orphan_pid_file" >/dev/null 2>&1 && orphan_killed=true

    if $orphan_killed; then
        pass "stop_timeout_run cleans orphan setsid PGID after leader exit"
    else
        fail "stop_timeout_run orphan PGID cleanup" "child survived after leader exit"
        return
    fi

    # 3. unregister_pid removes reaped PIDs from MANAGED_PIDS (bash 3.2 safe)
    local left_pids
    # shellcheck disable=SC2016
    left_pids=$(env EXITMAP_TEST_MODE=1 bash -c '
        source "$1" >/dev/null
        register_pid 111
        register_pid 222
        unregister_pid 111
        unregister_pid 222
        echo "count=${#MANAGED_PIDS[@]}"
    ' _ "$box/scripts/run-dns-validation.sh")
    if [[ "$left_pids" == "count=0" ]]; then
        pass "unregister_pid removes reaped PIDs cleanly"
    else
        fail "unregister_pid" "got $left_pids"
    fi
}

test_run_instance_timeout_and_cleanup() {
    local box
    box=$(make_runner_sandbox "run_instance")

    # 1. Bootstrap retry (attempt 1 fails -> staged in .failed, attempt 2 succeeds, tor_cache saved, tor_dir cleaned)
    local rc_retry=0
    # shellcheck disable=SC2016
    env EXITMAP_TEST_MODE=1 PATH="$box/bin:$PATH" \
        EXITMAP_DIR="$box/exitmap" EXITMAP_BIN="$box/exitmap/bin/exitmap" \
        TOR_PROGRESS_CHECK_INTERVAL=1 TOR_BOOTSTRAP_TIMEOUT=10 TOR_MAX_BOOTSTRAP_RETRIES=2 \
        RETRY_WAIT_SECONDS=0 SCAN_TIMEOUT=15 MOCK_EXITMAP_MODE=bootstrap_retry_then_success \
        bash -c '
            source "$1"
            TMP_DIR="$2/tmp"
            TOR_CACHE_DIR="$TMP_DIR/tor_cache"
            LOG_DIR="$2/logs"
            UNIFIED_LOG="$LOG_DIR/unified.log"
            : > "$UNIFIED_LOG"
            # Seed stale lines to ensure run_instance truncates log_file
            echo "Successfully started Tor" > "$2/logs/inst.log"
            run_instance "InstRetry" "$2/tmp/tor_retry" "$2/tmp/an_retry" "$2/logs/inst.log"
            rc=$?
            # During run_instance attempt 2, UNIFIED_LOG must NOT have been written to directly by retry staging
            if grep -q "Bootstrapped 25%" "$UNIFIED_LOG"; then
                echo "UNEXPECTED_UNIFIED_WRITE"
                exit 9
            fi
            flush_instance_log "$2/logs/inst.log"
            exit $rc
        ' _ "$box/scripts/run-dns-validation.sh" "$box" > "$box/logs/retry.out" 2>&1 || rc_retry=$?

    if [[ $rc_retry -eq 0 ]] && \
       [[ -f "$box/tmp/tor_cache/cached-consensus" ]] && \
       [[ ! -f "$box/tmp/tor_retry/lock" ]] && \
       [[ ! -e "$box/logs/inst.log" && ! -e "$box/logs/inst.log.failed" ]] && \
       grep -q "Bootstrapped 25%" "$box/logs/unified.log" && \
       grep -q "Success with" "$box/logs/unified.log"; then
        pass "run_instance stages retry logs, saves tor_cache, and cleans tor_dir on exit=0"
    else
        fail "run_instance retry & cache" "rc=$rc_retry out=$(cat "$box/logs/retry.out")"
        return
    fi

    # 2. Exit 124 (timeout SIGINT), exit 137 (timeout SIGKILL), exit 2, and exit 0 with 0 results all discard results & clean tor_dir/tor.pid
    local mode
    for mode in timeout_124 timeout_137 fail_exit2 zero_results; do
        local rc_fail=0
        local scan_to=15
        local kill_after_override=""
        local expected_msg=""
        case "$mode" in
            timeout_124)
                scan_to=1
                expected_msg="ended after SIGINT (exit=124)"
                ;;
            timeout_137)
                scan_to=1
                kill_after_override="0.2"
                expected_msg="killed after 2m grace (exit=137)"
                ;;
            fail_exit2)
                expected_msg="Failed (exit=2)"
                ;;
            zero_results)
                expected_msg="Completed with 0 results (exit=0)"
                ;;
        esac
        local tor_pid_record="$box/logs/tor_pid_${mode}"
        rm -f -- "$tor_pid_record"
        # shellcheck disable=SC2016
        env EXITMAP_TEST_MODE=1 PATH="$box/bin:$PATH" \
            EXITMAP_DIR="$box/exitmap" EXITMAP_BIN="$box/exitmap/bin/exitmap" \
            TOR_PROGRESS_CHECK_INTERVAL=1 TOR_BOOTSTRAP_TIMEOUT=10 TOR_MAX_BOOTSTRAP_RETRIES=1 \
            SCAN_TIMEOUT="$scan_to" MOCK_TIMEOUT_KILL_AFTER="$kill_after_override" \
            MOCK_EXITMAP_MODE="$mode" MOCK_SPAWN_TOR_CHILD=1 MOCK_DETACH_TOR_CHILD=1 \
            MOCK_TOR_PID_RECORD="$tor_pid_record" \
            bash -c '
                if [[ -z "${MOCK_TIMEOUT_KILL_AFTER:-}" ]]; then
                    unset MOCK_TIMEOUT_KILL_AFTER
                fi
                source "$1"
                TMP_DIR="$2/tmp"
                TOR_CACHE_DIR="$TMP_DIR/tor_cache"
                LOG_DIR="$2/logs"
                UNIFIED_LOG="$LOG_DIR/unified_${3}.log"
                : > "$UNIFIED_LOG"
                run_instance "Inst_$3" "$2/tmp/tor_$3" "$2/tmp/an_$3" "$2/logs/inst_${3}.log"
            ' _ "$box/scripts/run-dns-validation.sh" "$box" "$mode" > "$box/logs/${mode}.out" 2>&1 || rc_fail=$?
        local recorded_tor_pid=""
        [[ -f "$tor_pid_record" ]] && read -r recorded_tor_pid < "$tor_pid_record" || true
        local tor_alive=false
        if [[ -n "$recorded_tor_pid" ]] && kill -0 "$recorded_tor_pid" 2>/dev/null; then
            tor_alive=true
            kill -9 "$recorded_tor_pid" 2>/dev/null || true
        fi
        if [[ $rc_fail -eq 0 || -d "$box/tmp/tor_${mode}" || -d "$box/tmp/an_${mode}" || -z "$recorded_tor_pid" || "$tor_alive" == "true" ]] || \
           ! grep -qF "$expected_msg" "$box/logs/unified_${mode}.log"; then
            fail "run_instance $mode cleanup" "rc=$rc_fail tor_pid=$recorded_tor_pid tor_alive=$tor_alive tor_exists=$(test -d "$box/tmp/tor_${mode}" && echo yes || echo no) an_exists=$(test -d "$box/tmp/an_${mode}" && echo yes || echo no) log=$(cat "$box/logs/unified_${mode}.log" 2>/dev/null || true)"
            return
        fi
    done
    pass "run_instance cleans detached tor.pid, tor_dir, and analysis_dir on exit 124, 137, 2, and 0-results"
}

test_waves_split_and_cv_reconciliation() {
    local box
    box=$(make_runner_sandbox "waves_split")

    # 1. Wave retry must NOT double-count WAVE_STATS_FILE, and mixed instance exit retains only exit=0
    local rc_wave=0
    # shellcheck disable=SC2016
    env EXITMAP_TEST_MODE=1 PATH="$box/bin:$PATH" \
        EXITMAP_DIR="$box/exitmap" EXITMAP_BIN="$box/exitmap/bin/exitmap" \
        bash -c '
            set -euo pipefail
            source "$1"
            TMP_DIR="$2/tmp"
            OUTPUT_DIR="$2/public"
            LOG_DIR="$2/logs"
            UNIFIED_LOG="$LOG_DIR/wave_retry.log"
            TIMESTAMP="2026-12-03_00-00-01"
            WAVE_BATCH_SIZE=2
            WAVE_MAX_RETRIES=2
            RETRY_WAIT_SECONDS=0
            INSTANCE_STAGGER_DELAY=0
            : > "$UNIFIED_LOG"

            get_all_fingerprints() {
                printf "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\n" > "$1"
            }
            log_wave_progress() { :; }
            do_uploads() { touch "$(dirname "$OUTPUT_DIR")/wave_uploaded"; }

            run_instance() {
                local name=$1 tor_dir=$2 an_dir=$3 log_file=$4 exit_file=$5
                local attempt_marker="$(dirname "$an_dir")/wave_attempt_${name}"
                local c=1
                [[ -f "$attempt_marker" ]] && c=$(($(cat "$attempt_marker") + 1))
                echo "$c" > "$attempt_marker"
                # First wave try: both instances fail -> wave retry
                if [[ $c -eq 1 ]]; then
                    mkdir -p "$an_dir"
                    echo "{\"exit_fingerprint\":\"BAD\"}" > "$an_dir/dnshealth_BAD.json"
                    return 1
                fi
                # Second wave try: instance 1 succeeds, instance 2 times out (exit 124)
                if [[ "$name" == cv1_* ]]; then
                    mkdir -p "$an_dir"
                    while IFS= read -r fp; do
                        printf "{\"exit_fingerprint\":\"%s\",\"status\":\"success\"}\n" "$fp" > "$an_dir/dnshealth_${fp}.json"
                    done < "$exit_file"
                    return 0
                fi
                mkdir -p "$an_dir"
                printf "{\"exit_fingerprint\":\"STALE\",\"status\":\"success\"}\n" > "$an_dir/dnshealth_STALE.json"
                return 1
            }

            aggregate_results() {
                # Assert WAVE_STATS_FILE has exactly 1 wave line (not 2) with retries=1 and only 1 analysis dir
                local stats_lines
                stats_lines=$(wc -l < "$TMP_DIR/wave_stats_${TIMESTAMP}.jsonl" | tr -d " ")
                echo "stats_lines=$stats_lines args=$*" > "$(dirname "$OUTPUT_DIR")/wave_agg_args"
                [[ "$stats_lines" == "1" ]] || return 1
                [[ "$*" == *"cv1_w1"* && "$*" != *"cv2_w1"* ]] || return 1
                grep -q "\"retries\": 1" "$TMP_DIR/wave_stats_${TIMESTAMP}.jsonl"
            }

            run_cross_validate_waves 2
        ' _ "$box/scripts/run-dns-validation.sh" "$box" > "$box/logs/wave_reconcile.out" 2>&1 || rc_wave=$?

    if [[ $rc_wave -eq 0 && -f "$box/wave_uploaded" && ! -f "$box/tmp/wave_stats_2026-12-03_00-00-01.jsonl" ]]; then
        pass "wave retry writes WAVE_STATS_FILE once, keeps only exit=0 dirs, and cleans temp stats"
    else
        fail "wave retry & stats reconciliation" "rc=$rc_wave agg=$(cat "$box/wave_agg_args" 2>/dev/null || echo none)"
        return
    fi

    # 2. run_split must NOT aggregate or upload on partial shard failure (1 of 2 fails)
    local rc_split_partial=0
    # shellcheck disable=SC2016
    env EXITMAP_TEST_MODE=1 PATH="$box/bin:$PATH" bash -c '
        source "$1"
        TMP_DIR="$2/tmp"
        OUTPUT_DIR="$2/public"
        LOG_DIR="$2/logs"
        UNIFIED_LOG="$LOG_DIR/split_partial.log"
        TIMESTAMP="2026-12-03_00-00-02"
        INSTANCE_COUNT=2
        INSTANCE_STAGGER_DELAY=0
        : > "$UNIFIED_LOG"
        prepare_tor_dir() { mkdir -p "$1"; }
        activate_venv() { :; }
        cleanup_instance() { :; }
        python3() {
            if [[ "$*" == *"get_exit_fingerprints.py"* ]]; then
                printf "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n" > "${FPS_BASE}.1"
                printf "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\n" > "${FPS_BASE}.2"
                return 0
            fi
            return 0
        }
        run_instance() {
            local name=$1 tor_dir=$2 an_dir=$3
            mkdir -p "$an_dir"
            if [[ "$name" == "splitInstance1" ]]; then
                echo "{\"status\":\"success\"}" > "$an_dir/dnshealth_A.json"
                return 0
            fi
            return 1
        }
        aggregate_results() { touch "$2/split_partial_agg"; return 0; }
        do_uploads() { touch "$2/split_partial_upload"; }
        run_split
    ' _ "$box/scripts/run-dns-validation.sh" "$box" >/dev/null 2>&1 || rc_split_partial=$?

    if [[ $rc_split_partial -ne 0 && ! -e "$box/split_partial_agg" && ! -e "$box/split_partial_upload" ]] && \
       [[ ! -d "$box/tmp/analysis_2026-12-03_00-00-02_split1" ]]; then
        pass "run_split aborts without aggregating/uploading on partial shard failure"
    else
        fail "run_split partial failure guard" "rc=$rc_split_partial"
        return
    fi

    # 3. PR #13 reconciliation hunks preserved + cross-validate partial survival + split full success + temp cleanup
    if grep -q 'wrong_ip_partial' "$box/scripts/run-dns-validation.sh" && \
       grep -q 'A relay passes only when no probe returned a wrong IP' "$box/scripts/run-dns-validation.sh"; then
        pass "PR #13 summary and cross-validation wording preserved"
    else
        fail "PR #13 reconciliation check" "missing PR #13 hunks in run-dns-validation.sh"
        return
    fi

    # 4. Non-wave run_cross_validate keeps only exit=0 analysis dirs and run_split succeeds when all shards pass
    local rc_cv=0 rc_split_ok=0
    # shellcheck disable=SC2016
    env EXITMAP_TEST_MODE=1 PATH="$box/bin:$PATH" bash -c '
        source "$1"
        TMP_DIR="$2/tmp"
        OUTPUT_DIR="$2/public"
        LOG_DIR="$2/logs"
        UNIFIED_LOG="$LOG_DIR/cv_nonwave.log"
        TIMESTAMP="2026-12-03_00-00-03"
        INSTANCE_COUNT=2
        WAVE_BATCH_SIZE=0
        INSTANCE_STAGGER_DELAY=0
        : > "$UNIFIED_LOG"
        run_instance() {
            local name=$1 tor_dir=$2 an_dir=$3
            mkdir -p "$an_dir"
            if [[ "$name" == "cvInstance1" ]]; then
                echo "{\"status\":\"success\"}" > "$an_dir/dnshealth_A.json"
                return 0
            fi
            return 1
        }
        aggregate_results() {
            echo "$*" > "$(dirname "$OUTPUT_DIR")/cv_agg_args"
            [[ "$*" == *"cv1"* && "$*" != *"cv2"* ]]
        }
        do_uploads() { touch "$(dirname "$OUTPUT_DIR")/cv_uploaded"; }
        run_cross_validate
    ' _ "$box/scripts/run-dns-validation.sh" "$box" >/dev/null 2>&1 || rc_cv=$?

    # shellcheck disable=SC2016
    env EXITMAP_TEST_MODE=1 PATH="$box/bin:$PATH" bash -c '
        source "$1"
        TMP_DIR="$2/tmp"
        OUTPUT_DIR="$2/public"
        LOG_DIR="$2/logs"
        UNIFIED_LOG="$LOG_DIR/split_ok.log"
        TIMESTAMP="2026-12-03_00-00-04"
        INSTANCE_COUNT=2
        INSTANCE_STAGGER_DELAY=0
        : > "$UNIFIED_LOG"
        prepare_tor_dir() { mkdir -p "$1"; }
        activate_venv() { :; }
        cleanup_instance() { :; }
        python3() {
            if [[ "$*" == *"get_exit_fingerprints.py"* ]]; then
                printf "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n" > "${FPS_BASE}.1"
                printf "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\n" > "${FPS_BASE}.2"
                return 0
            fi
            return 0
        }
        run_instance() {
            local name=$1 tor_dir=$2 an_dir=$3
            mkdir -p "$an_dir"
            echo "{\"status\":\"success\"}" > "$an_dir/dnshealth_${name}.json"
            return 0
        }
        aggregate_results() {
            [[ "$*" == *"split1"* && "$*" == *"split2"* ]]
        }
        do_uploads() { touch "$(dirname "$OUTPUT_DIR")/split_ok_uploaded"; }
        run_split
    ' _ "$box/scripts/run-dns-validation.sh" "$box" >/dev/null 2>&1 || rc_split_ok=$?

    if [[ $rc_cv -eq 0 && -f "$box/cv_uploaded" && $rc_split_ok -eq 0 && -f "$box/split_ok_uploaded" ]]; then
        pass "non-wave run_cross_validate filters failed dirs and run_split publishes when all shards succeed"
    else
        fail "cv/split reconciliation" "rc_cv=$rc_cv rc_split_ok=$rc_split_ok"
        return
    fi

    # 5. wait_for_bootstrap handles empty early log under set -euo pipefail, parses Bootstrapped % portably,
    #    count_results handles missing dir safely, and cleanup_all flushes/removes TIMESTAMP temp files
    local boot_out="" ts_clean="2026-12-03_00-00-05"
    # shellcheck disable=SC2016
    boot_out=$(env EXITMAP_TEST_MODE=1 TOR_PROGRESS_CHECK_INTERVAL=1 TOR_BOOTSTRAP_TIMEOUT=10 bash -c '
        set -euo pipefail
        source "$1"
        TMP_DIR="$2/tmp"
        LOG_DIR="$2/logs"
        UNIFIED_LOG="$LOG_DIR/boot_pct.log"
        TIMESTAMP="$3"
        : > "$UNIFIED_LOG"

        # count_results on nonexistent directory must return 0 without failing pipefail
        missing_cnt=$(count_results "$TMP_DIR/nonexistent_dir")
        [[ "$missing_cnt" == "0" ]] || exit 11

        # Empty log on first poll must not abort wait_for_bootstrap under set -euo pipefail
        log_file="$TMP_DIR/exitmap_${TIMESTAMP}_cv1_w1.log"
        : > "$log_file"
        (sleep 1.2; echo "Bootstrapped 42% (loading_descriptors)" >> "$log_file"; sleep 1.2; echo "Successfully started Tor" >> "$log_file") &
        bg=$!
        wait_for_bootstrap "$log_file" "InstPct" "$TMP_DIR/tor_pct" "$bg"
        wait "$bg" 2>/dev/null || true

        # Seed leftover temp artifacts for cleanup_all
        echo "leftover-single" > "$TMP_DIR/exitmap_single_${TIMESTAMP}.log"
        echo "leftover-wave" > "$TMP_DIR/exitmap_${TIMESTAMP}_cv2_w1.log"
        touch "$TMP_DIR/exitmap_fps_all_${TIMESTAMP}" "$TMP_DIR/exitmap_fps_wave1_${TIMESTAMP}" \
              "$TMP_DIR/wave_stats_${TIMESTAMP}.jsonl" "$TMP_DIR/bootstrap_temp_${TIMESTAMP}.log"
        cleanup_all
    ' _ "$box/scripts/run-dns-validation.sh" "$box" "$ts_clean" 2>&1)

    if [[ "$boot_out" == *"Bootstrapping 42%"* ]] && \
       grep -q "leftover-single" "$box/logs/boot_pct.log" && \
       grep -q "leftover-wave" "$box/logs/boot_pct.log" && \
       [[ ! -e "$box/tmp/exitmap_fps_all_${ts_clean}" && ! -e "$box/tmp/wave_stats_${ts_clean}.jsonl" && ! -e "$box/tmp/bootstrap_temp_${ts_clean}.log" ]]; then
        pass "wait_for_bootstrap parses Bootstrapped % portably and cleanup_all flushes/removes TIMESTAMP temp artifacts"
    else
        fail "bootstrap % / cleanup_all temp artifacts" "out=$boot_out"
    fi
}

test_pages_deploy_dry_run_and_app_js() {
    local box="$WORK/pages_sandbox"
    mkdir -p "$box/scripts" "$box/public" "$box/functions" "$box/bin"
    cp "$REPO_DIR/scripts/common.sh" "$REPO_DIR/scripts/pages-deploy.sh" "$box/scripts/"
    cp "$REPO_DIR/public/index.html" "$REPO_DIR/public/app.js" "$REPO_DIR/public/sitemap.xml" "$box/public/"
    cp "$REPO_DIR/functions/[[path]].js" "$box/functions/"
    chmod +x "$box/scripts"/*.sh
    printf '#!/usr/bin/env bash\nexit 0\n' > "$box/bin/node"
    printf '#!/usr/bin/env bash\nexit 0\n' > "$box/bin/npm"
    chmod +x "$box/bin/node" "$box/bin/npm"

    cat > "$box/config.env" <<EOF
CLOUDFLARE_ACCOUNT_ID=acct123
CLOUDFLARE_API_TOKEN=tok123
PAGES_PROJECT_NAME=exitdnshealth-test
R2_ENABLED=true
R2_BUCKET=test-r2
DO_ENABLED=false
EOF
    chmod 600 "$box/config.env"

    local dry_out=""
    dry_out=$(PATH="$box/bin:$PATH" "$box/scripts/pages-deploy.sh" --dry-run 2>&1)
    if [[ -f "$box/wrangler.toml" ]] && \
       grep -qE 'app\.js\?v=[0-9a-f]{12}' "$box/pages-static/index.html" && \
       [[ "$dry_out" != *"same file"* ]]; then
        pass "pages-deploy.sh --dry-run generates wrangler.toml and cache-busted pages-static/index.html"
    else
        fail "pages-deploy.sh --dry-run" "out=$dry_out"
    fi
}

echo "Running exitmap-dns-health-deploy maintenance & upload tests..."
test_do_uploads_single_local_backup
test_parallel_flock_dedup
test_failure_cleanup_and_rclone_filters
test_prune_backups
test_log_maintenance_and_tor_cleanup
test_bootstrap_and_failure_hardening
test_scan_timeout_and_config_validation
test_process_tree_and_cleanup_safety
test_run_instance_timeout_and_cleanup
test_waves_split_and_cv_reconciliation
test_pages_deploy_dry_run_and_app_js

echo ""
echo "Summary: $TESTS_PASSED passed, $TESTS_FAILED failed"
[[ $TESTS_FAILED -eq 0 ]]
