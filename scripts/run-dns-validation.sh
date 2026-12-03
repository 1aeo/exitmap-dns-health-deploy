#!/bin/bash
# exitmap DNS Health Validation Runner
#
# Modes:
#   Single:           Default, one instance scans all relays
#   Cross-validation: N instances scan ALL relays; pass if any succeeds and none return a wrong IP
#   Split:            N instances divide relays, merge results
#
# Usage:
#   ./scripts/run_dns_validation.sh                    # Single instance
#   ./scripts/run_dns_validation.sh -c 2               # Cross-validate with 2 instances
#   ./scripts/run_dns_validation.sh --cross-validate 3 # Cross-validate with 3 instances
#   ./scripts/run_dns_validation.sh -s 4               # Split relays among 4 instances
#   ./scripts/run_dns_validation.sh --split 2          # Split relays among 2 instances
#
# Configuration:
#   Copy config.env.example to config.env and customize settings.

set -euo pipefail

# Ensure sufficient file descriptors for parallel circuit operations
# (4 instances × 128 circuits × overhead = ~5k needed, 128k provides large safety margin)
ulimit -n 131072 2>/dev/null || true

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEPLOY_DIR="$(dirname "$SCRIPT_DIR")"
# Exitmap is a sibling directory to the deploy dir
EXITMAP_DIR="${EXITMAP_DIR:-$(dirname "$DEPLOY_DIR")/exitmap}"

# Parse command line arguments
MODE="${MODE:-single}"
INSTANCE_COUNT="${INSTANCE_COUNT:-1}"

# Validate command-line arguments
validate_args() {
    # Validate INSTANCE_COUNT is positive integer between 1-16
    if [[ "$MODE" != "single" ]]; then
        if ! [[ "$INSTANCE_COUNT" =~ ^[0-9]+$ ]]; then
            echo "Error: Instance count must be a number, got: $INSTANCE_COUNT" >&2
            exit 1
        fi
        if [[ "$INSTANCE_COUNT" -lt 1 ]] || [[ "$INSTANCE_COUNT" -gt 16 ]]; then
            echo "Error: Instance count must be 1-16, got: $INSTANCE_COUNT" >&2
            exit 1
        fi
    fi
}

if [[ "${EXITMAP_TEST_MODE:-0}" != "1" ]]; then
    while [[ $# -gt 0 ]]; do
        case $1 in
            -c|--cross-validate)
                MODE="cross-validate"
                INSTANCE_COUNT="${2:-2}"
                shift 2
                ;;
            -s|--split)
                MODE="split"
                INSTANCE_COUNT="${2:-2}"
                shift 2
                ;;
            -p|--parallel)
                # Legacy: treat --parallel as --cross-validate 2
                MODE="cross-validate"
                INSTANCE_COUNT=2
                shift
                ;;
            -h|--help)
                echo "Usage: $0 [OPTIONS]"
                echo ""
                echo "Options:"
                echo "  -c, --cross-validate N   Cross-validation mode with N instances"
                echo "                           (all scan all relays; fails if any probe returns wrong IP)"
                echo "  -s, --split N            Split mode with N instances"
                echo "                           (divide relays among instances)"
                echo "  -p, --parallel           Legacy: same as --cross-validate 2"
                echo "  -h, --help               Show this help"
                exit 0
                ;;
            *)
                shift
                ;;
        esac
    done

    validate_args
fi

# Load configuration
if [[ -f "$DEPLOY_DIR/config.env" ]]; then
    source "$DEPLOY_DIR/config.env"
elif [[ -f "$EXITMAP_DIR/config.env" ]]; then
    source "$EXITMAP_DIR/config.env"
else
    echo "Warning: config.env not found. Using defaults."
fi

# Default configuration
# Use DEPLOY_DIR for outputs (not EXITMAP_DIR which may not exist as expected)
OUTPUT_DIR="${OUTPUT_DIR:-$DEPLOY_DIR/public}"
LOG_DIR="${LOG_DIR:-$DEPLOY_DIR/logs}"
TMP_DIR="${TMP_DIR:-$DEPLOY_DIR/tmp}"
LOCK_FILE="${TMP_DIR}/exitmap_dns_health.lock"
BUILD_DELAY="${BUILD_DELAY:-0}"
DELAY_NOISE="${DELAY_NOISE:-0}"

# Auto-scale MAX_PENDING_CIRCUITS based on instance count to prevent process explosion
# Each exitmap instance spawns a multiprocessing.Process PER circuit, so:
# - Single instance: 128 circuits = ~128 processes
# - 4 instances × 128 = 512 processes (too many, causes OOM)
# Solution: Scale down per-instance circuits to keep total ~128
if [[ "$MODE" != "single" ]] && [[ -z "${MAX_PENDING_CIRCUITS:-}" ]]; then
    # Auto-calculate: target ~128 total concurrent circuits across all instances
    MAX_PENDING_CIRCUITS=$((128 / INSTANCE_COUNT))
    # Minimum 16 to maintain some parallelism
    [[ $MAX_PENDING_CIRCUITS -lt 16 ]] && MAX_PENDING_CIRCUITS=16
    export MAX_PENDING_CIRCUITS
fi

# Export settings for the Python modules (read from environment)
[[ -n "${MAX_PENDING_CIRCUITS:-}" ]] && export MAX_PENDING_CIRCUITS
[[ -n "${RELIABLE_FIRST_HOP:-}" ]] && export RELIABLE_FIRST_HOP
[[ -n "${DNS_WILDCARD_DOMAIN:-}" ]] && export DNS_WILDCARD_DOMAIN
[[ -n "${DNS_EXPECTED_IP:-}" ]] && export DNS_EXPECTED_IP
[[ -n "${DNS_QUERY_TIMEOUT:-}" ]] && export DNS_QUERY_TIMEOUT
[[ -n "${DNS_MAX_RETRIES:-}" ]] && export DNS_MAX_RETRIES
[[ -n "${DNS_HARD_TIMEOUT:-}" ]] && export DNS_HARD_TIMEOUT
[[ -n "${DNS_RETRY_DELAY:-}" ]] && export DNS_RETRY_DELAY
FIRST_HOP="${FIRST_HOP:-}"
# Export first hop for tracking in dnshealth module results
[[ -n "${FIRST_HOP}" ]] && export EXITMAP_FIRST_HOP="$FIRST_HOP"
ALL_EXITS="${ALL_EXITS:-true}"
DO_ENABLED="${DO_ENABLED:-false}"
R2_ENABLED="${R2_ENABLED:-false}"

# Tor bootstrap retry settings
export TOR_BOOTSTRAP_TIMEOUT="${TOR_BOOTSTRAP_TIMEOUT:-90}"
TOR_MAX_BOOTSTRAP_RETRIES="${TOR_MAX_BOOTSTRAP_RETRIES:-3}"
TOR_PROGRESS_CHECK_INTERVAL="${TOR_PROGRESS_CHECK_INTERVAL:-10}"

# Timing constants
INSTANCE_STAGGER_DELAY=5
RETRY_WAIT_SECONDS=10
# Legacy stall setting kept for config/test compatibility; watchdog replaced by SCAN_TIMEOUT
SCAN_STALL_TIMEOUT="${SCAN_STALL_TIMEOUT:-360}"
# Hard total wall-clock limit per exitmap run (seconds), enforced via timeout -s INT -k 2m
SCAN_TIMEOUT="${SCAN_TIMEOUT:-2100}"

# Persistent cache for Tor consensus/descriptors (survives exitmap cleanup)
TOR_CACHE_DIR="$TMP_DIR/tor_cache"

# Validate exitmap installation
EXITMAP_BIN="$EXITMAP_DIR/bin/exitmap"
if [[ "${EXITMAP_TEST_MODE:-0}" != "1" ]] && [[ ! -f "$EXITMAP_BIN" ]]; then
    echo "ERROR: exitmap not found at: $EXITMAP_BIN" >&2
    echo "" >&2
    echo "Expected directory structure:" >&2
    echo "  EXITMAP_DIR/bin/exitmap" >&2
    echo "" >&2
    echo "Current EXITMAP_DIR: $EXITMAP_DIR" >&2
    echo "" >&2
    echo "To fix, either:" >&2
    echo "  1. Set EXITMAP_DIR in config.env to point to the exitmap installation" >&2
    echo "  2. Move exitmap-dns-health-deploy inside the exitmap directory" >&2
    exit 1
fi

TIMESTAMP=$(date +%Y-%m-%d_%H-%M-%S)
# Single unified log file for both script and exitmap output
UNIFIED_LOG="$LOG_DIR/validation_${TIMESTAMP}.log"

# Logging helper - writes to unified log
log() { 
    echo "[$(date +'%Y-%m-%d %H:%M:%S')] $1" | tee -a "$UNIFIED_LOG"
}

# Helper: Count result files in directory
count_results() {
    [[ -d "$1" ]] || { echo 0; return 0; }
    find "$1" -name "dnshealth_*.json" 2>/dev/null | wc -l | tr -d '[:space:]'
}

# Helper: Activate virtual environment
activate_venv() {
    cd "$EXITMAP_DIR"
    if [[ -d ".venv" ]]; then
        source .venv/bin/activate
    elif [[ -d "venv" ]]; then
        source venv/bin/activate
    fi
}

# Helper: Read JSON report summary (returns formatted lines)
read_report_summary() {
    local report_file=$1
    python3 -c "
import json, sys
try:
    with open('$report_file') as f:
        m = json.load(f)['metadata']
        scan = m.get('scan', {})
        # Relay counts (new field names)
        consensus = m.get('consensus_relays', 0)
        tested = m.get('tested_relays', 0)
        unreachable = m.get('unreachable_relays', 0)
        print(f\"Consensus relays: {consensus}\")
        print(f\"Tested (reachable): {tested} ({m.get('reachability_rate_percent', 100):.2f}%)\")
        if unreachable > 0:
            print(f\"Unreachable Relays: {unreachable}\")
        # DNS results (new dns_ prefixed field names)
        dns_rate = m.get('dns_success_rate_percent', 0)
        print(f\"DNS Success: {m.get('dns_success', 0)} ({dns_rate}%)\")
        print(f\"DNS Fail: {m.get('dns_fail', 0)}\")
        print(f\"DNS Timeout: {m.get('dns_timeout', 0)}\")
        wrong = m.get('dns_wrong_ip', 0)
        partial = m.get('cross_validation', {}).get('wrong_ip_partial') or 0
        print(f\"DNS Wrong IP: {wrong}{f' ({partial} partial)' if partial else ''}\")
        print(f\"DNS SOCKS Error: {m.get('dns_socks_error', 0)}\")
        print(f\"DNS Network Error: {m.get('dns_network_error', 0)}\")
        # Scan mode info
        scan_type = scan.get('type', 'single')
        if scan_type == 'cross_validate':
            cv = m.get('cross_validation', {})
            print(f\"Scan Mode: Cross-validation ({scan.get('instances', 0)} instances)\")
            print(f\"Relays recovered by CV: {cv.get('relays_improved', 'N/A')}\")
        elif scan_type == 'split':
            print(f\"Scan Mode: Split ({scan.get('instances', 0)} instances)\")
except Exception as e:
    print(f'Could not read results: {e}')
" 2>&1
}

# Atomic lock to prevent concurrent runs
acquire_lock() {
    exec 9>"$LOCK_FILE"
    if ! flock -n 9; then
        log "Another instance is already running. Exiting."
        exit 0
    fi
    echo $$ >&9
}

# === Process Management ===
# Global array to track managed process IDs (safer than pkill patterns)
declare -a MANAGED_PIDS=()
declare -a MANAGED_TOR_DIRS=()

# Register a PID for cleanup tracking
register_pid() {
    MANAGED_PIDS+=("$1")
}

# Remove a reaped PID from cleanup tracking
unregister_pid() {
    local target=$1
    [[ -z "$target" ]] && return 0
    local -a kept=()
    local p
    for p in "${MANAGED_PIDS[@]:-}"; do
        if [[ -n "$p" && "$p" != "$target" ]]; then
            kept+=("$p")
        fi
    done
    if [[ ${#kept[@]} -gt 0 ]]; then
        MANAGED_PIDS=("${kept[@]}")
    else
        MANAGED_PIDS=()
    fi
}

# Check whether any non-zombie process remains in a process group
is_pgid_running() {
    local pgid=$1
    [[ -n "$pgid" && "$pgid" != "0" ]] || return 1
    kill -0 -"$pgid" 2>/dev/null || return 1
    local states st
    states=$(ps -o stat= -g "$pgid" 2>/dev/null) || return 1
    while IFS= read -r st; do
        st="${st//[[:space:]]/}"
        if [[ -n "$st" && "${st:0:1}" != "Z" ]]; then
            return 0
        fi
    done <<< "$states"
    return 1
}

# Kill a process and its children by PID or setsid process group (safer than pattern matching)
kill_process_tree() {
    local pid=$1
    [[ -z "$pid" || "$pid" == "$$" ]] && return 0

    local my_pgid=""
    my_pgid=$(ps -o pgid= -p $$ 2>/dev/null | tr -d '[:space:]') || true

    local pgid=""
    if kill -0 "$pid" 2>/dev/null; then
        pgid=$(ps -o pgid= -p "$pid" 2>/dev/null | tr -d '[:space:]') || true
    elif kill -0 -"$pid" 2>/dev/null; then
        # setsid assigns PGID == leader PID even after timeout itself exits
        pgid="$pid"
    else
        return 0
    fi

    if [[ -n "$pgid" ]] && [[ "$pgid" != "0" ]] && [[ "$pgid" != "$my_pgid" ]]; then
        # Kill separate process group (never our own PGID)
        if is_pgid_running "$pgid"; then
            kill -TERM -"$pgid" 2>/dev/null || true
            sleep 0.5
            if is_pgid_running "$pgid"; then
                kill -9 -"$pgid" 2>/dev/null || true
            fi
        fi
    else
        # Fallback when child shares our PGID (e.g. background subshell) or PGID unavailable:
        # terminate descendants first, then target PID directly
        local child_pids="" cpid
        child_pids=$(pgrep -P "$pid" 2>/dev/null) || true
        for cpid in $child_pids; do
            kill_process_tree "$cpid"
        done
        if is_pid_running "$pid"; then
            kill -TERM "$pid" 2>/dev/null || true
            sleep 0.5
            if is_pid_running "$pid"; then
                kill -9 "$pid" 2>/dev/null || true
            fi
        fi
    fi
}

# Stop a timeout-wrapped run via SIGINT to its process group, then escalate if needed
stop_timeout_run() {
    local pid=$1
    [[ -z "$pid" || "$pid" == "$$" ]] && return 0

    local my_pgid=""
    my_pgid=$(ps -o pgid= -p $$ 2>/dev/null | tr -d '[:space:]') || true

    local pgid=""
    if kill -0 "$pid" 2>/dev/null; then
        pgid=$(ps -o pgid= -p "$pid" 2>/dev/null | tr -d '[:space:]') || true
    elif kill -0 -"$pid" 2>/dev/null; then
        pgid="$pid"
    else
        return 0
    fi

    local use_pgid=false
    if [[ -n "$pgid" ]] && [[ "$pgid" != "0" ]] && [[ "$pgid" != "$my_pgid" ]]; then
        use_pgid=true
        kill -INT -"$pgid" 2>/dev/null || true
    else
        kill -INT "$pid" 2>/dev/null || true
    fi

    local waited=0
    while [[ $waited -lt 10 ]]; do
        if ! is_pid_running "$pid"; then
            if ! $use_pgid || ! is_pgid_running "$pgid"; then
                break
            fi
        fi
        sleep 0.5
        waited=$((waited + 1))
    done
    kill_process_tree "$pid"
}

# Merge per-instance attempt logs sequentially into UNIFIED_LOG and clean up
flush_instance_log() {
    local log_file=$1
    [[ -n "$log_file" && "$log_file" != "${UNIFIED_LOG:-}" ]] || return 0
    if [[ -n "${UNIFIED_LOG:-}" && -d "$(dirname "$UNIFIED_LOG")" ]]; then
        if [[ -s "${log_file}.failed" ]]; then
            cat "${log_file}.failed" >> "$UNIFIED_LOG" 2>/dev/null || true
        fi
        if [[ -s "$log_file" ]]; then
            cat "$log_file" >> "$UNIFIED_LOG" 2>/dev/null || true
        fi
    fi
    rm -f -- "${log_file}.failed" "$log_file" 2>/dev/null || true
}

# Cleanup a single tor directory (without pkill pattern matching)
cleanup_instance() {
    local tor_dir=$1
    
    # Find and kill tor process by its PID file if it exists
    local tor_pid_file="$tor_dir/tor.pid"
    if [[ -f "$tor_pid_file" ]]; then
        local tor_pid
        tor_pid=$(cat "$tor_pid_file" 2>/dev/null) || true
        [[ -n "$tor_pid" ]] && kill_process_tree "$tor_pid"
    fi
    
    # Preserve cached-* files for faster Tor bootstrap (valid ~3 hours)
    # Delete everything else (lock, keys, state, auth cookies)
    if [[ -d "$tor_dir" ]]; then
        find "$tor_dir" -mindepth 1 -maxdepth 1 \
            ! -name 'cached-consensus' \
            ! -name 'cached-descriptors' \
            ! -name 'cached-descriptors.new' \
            ! -name 'cached-certs' \
            -exec rm -rf {} \; 2>/dev/null || true
    fi
}

cleanup_all() {
    log "Cleaning up..."
    
    # 1. Kill all tracked/managed PIDs first (safe - we started these)
    for pid in "${MANAGED_PIDS[@]:-}"; do
        kill_process_tree "$pid"
    done
    MANAGED_PIDS=()
    
    # 2. Kill all direct child processes of this script (safe - only our children)
    # This catches any background processes we spawned
    local children
    children=$(pgrep -P $$ 2>/dev/null) || true
    for child_pid in $children; do
        kill_process_tree "$child_pid"
    done
    
    # 3. Clean up tracked tor directories
    for tor_dir in "${MANAGED_TOR_DIRS[@]:-}"; do
        cleanup_instance "$tor_dir"
    done
    MANAGED_TOR_DIRS=()
    
    # 4. Clean up any remaining tor directories from known paths and active temp dirs
    for i in $(seq 1 16); do
        cleanup_instance "$TMP_DIR/exitmap_tor_$i"
        cleanup_instance "$TMP_DIR/exitmap_tor_w${i}_1"
        cleanup_instance "$TMP_DIR/exitmap_tor_w${i}_2"
        cleanup_instance "$TMP_DIR/exitmap_tor_w${i}_3"
        cleanup_instance "$TMP_DIR/exitmap_tor_w${i}_4"
    done
    cleanup_instance "$TMP_DIR/exitmap_tor"
    cleanup_instance "$TMP_DIR/exitmap_tor_temp"
    if [[ -d "${TMP_DIR:-}" ]]; then
        local was_nullglob=false
        shopt -q nullglob && was_nullglob=true
        shopt -s nullglob
        local extra_tor_dir
        for extra_tor_dir in "$TMP_DIR"/exitmap_tor_*; do
            [[ -d "$extra_tor_dir" ]] && cleanup_instance "$extra_tor_dir"
        done
        $was_nullglob || shopt -u nullglob
    fi
    
    # 5. Remove redundant per-wave tor directories once shared cache is populated,
    #    and prune any stale exitmap_tor_* directories older than 24 hours.
    #    ($TOR_CACHE_DIR is named tor_cache, never exitmap_tor_*.)
    if [[ -n "${TOR_CACHE_DIR:-}" && -d "$TOR_CACHE_DIR" ]] && compgen -G "$TOR_CACHE_DIR/cached-*" >/dev/null; then
        local was_nullglob=false
        shopt -q nullglob && was_nullglob=true
        shopt -s nullglob
        local wave_dir
        for wave_dir in "$TMP_DIR"/exitmap_tor_w*; do
            [[ -d "$wave_dir" ]] && rm -rf -- "$wave_dir" 2>/dev/null || true
        done
        $was_nullglob || shopt -u nullglob
    fi
    if [[ -d "${TMP_DIR:-}" ]]; then
        find "$TMP_DIR" -mindepth 1 -maxdepth 1 -type d -name 'exitmap_tor_*' -mmin +1440 -exec rm -rf -- {} + 2>/dev/null || true
    fi

    # 6. Flush any remaining current-run instance logs and clean up temp files
    local log_file
    for log_file in "${INSTANCE_LOGS[@]:-}" "${WAVE_INSTANCE_LOGS[@]:-}"; do
        [[ -n "$log_file" ]] && flush_instance_log "$log_file"
    done
    if [[ -n "${TIMESTAMP:-}" && -d "${TMP_DIR:-}" ]]; then
        flush_instance_log "$TMP_DIR/exitmap_single_${TIMESTAMP}.log"
        local was_nullglob=false
        shopt -q nullglob && was_nullglob=true
        shopt -s nullglob
        for log_file in "$TMP_DIR"/exitmap_"${TIMESTAMP}"_*.log; do
            [[ -f "$log_file" ]] && flush_instance_log "$log_file"
        done
        $was_nullglob || shopt -u nullglob
        rm -f -- "$TMP_DIR"/exitmap_fps_*"${TIMESTAMP}"* \
                 "$TMP_DIR/wave_stats_${TIMESTAMP}.jsonl" \
                 "$TMP_DIR/bootstrap_temp_${TIMESTAMP}.log" 2>/dev/null || true
    fi
    rm -f -- "$LOCK_FILE" "$TMP_DIR"/exitmap_fps_*.txt "$TMP_DIR/bootstrap_temp.log" 2>/dev/null || true
}

# Helper: Save cached Tor files to persistent storage
save_tor_cache() {
    local tor_dir=$1
    [[ -d "$tor_dir" ]] || return 0
    mkdir -p "$TOR_CACHE_DIR"
    # Copy non-empty cached files (glob is faster than find for few files)
    for f in "$tor_dir"/cached-*; do
        [[ -s "$f" ]] && cp -p "$f" "$TOR_CACHE_DIR/"
    done 2>/dev/null || true
}

# Helper: Restore cached Tor files from persistent storage
restore_tor_cache() {
    local tor_dir=$1
    [[ -d "$TOR_CACHE_DIR" ]] || return 0
    mkdir -p "$tor_dir"
    cp -p "$TOR_CACHE_DIR"/cached-* "$tor_dir/" 2>/dev/null || true
}

# Helper: Prepare tor directory (cleanup + create + restore cache)
prepare_tor_dir() {
    local tor_dir=$1
    local parent_dir
    parent_dir="$(dirname "$tor_dir")"
    cleanup_instance "$tor_dir"
    mkdir -p "$parent_dir"
    if [[ ! -k "$parent_dir" ]]; then
        chmod 700 "$parent_dir" 2>/dev/null || true
    fi
    mkdir -p "$tor_dir"
    chmod 700 "$tor_dir"
    restore_tor_cache "$tor_dir"
}

# Check whether a background PID is still running (returns false for dead or zombie PIDs)
is_pid_running() {
    local pid=$1
    [[ -n "$pid" ]] || return 1
    kill -0 "$pid" 2>/dev/null || return 1
    local state
    state=$(ps -o stat= -p "$pid" 2>/dev/null | tr -d '[:space:]') || return 1
    [[ -n "$state" && "${state:0:1}" != "Z" ]]
}

# Wait for bootstrap completion
wait_for_bootstrap() {
    local log_file=$1
    local instance_name=$2
    local tor_dir="${3:-}"  # Optional tor_dir for cache saving
    local proc_pid="${4:-}"
    local start_time=$(date +%s)
    
    while true; do
        sleep "$TOR_PROGRESS_CHECK_INTERVAL"
        local now=$(date +%s)
        local elapsed=$((now - start_time))
        
        # Single grep pass to check status and get bootstrap percentage
        local log_status=""
        [[ -f "$log_file" ]] && log_status=$(grep -E '(Successfully started Tor|Couldn.t launch Tor|Bootstrapped [0-9]+)' "$log_file" 2>/dev/null | tail -5 || true)
        
        # Check for successful bootstrap (bash pattern match - no subprocess)
        if [[ "$log_status" == *"Successfully started Tor"* ]]; then
            log "$instance_name: Bootstrap complete (${elapsed}s)"
            # Save cache immediately after bootstrap
            [[ -n "$tor_dir" ]] && save_tor_cache "$tor_dir"
            return 0
        fi
        
        # Check for bootstrap failure
        if [[ "$log_status" == *"Couldn't launch Tor"* ]]; then
            log "$instance_name: Bootstrap failed"
            return 1
        fi

        # Fail fast if exitmap exited before completing bootstrap (re-check log once to avoid race)
        if [[ -n "$proc_pid" ]] && ! is_pid_running "$proc_pid"; then
            [[ -f "$log_file" ]] && log_status=$(grep -E '(Successfully started Tor|Couldn.t launch Tor)' "$log_file" 2>/dev/null | tail -5 || true)
            if [[ "$log_status" == *"Successfully started Tor"* ]]; then
                log "$instance_name: Bootstrap complete (${elapsed}s)"
                [[ -n "$tor_dir" ]] && save_tor_cache "$tor_dir"
                return 0
            fi
            log "$instance_name: Process exited before bootstrap completed (${elapsed}s)"
            return 1
        fi
        
        # Check for timeout
        if [ $elapsed -gt "$TOR_BOOTSTRAP_TIMEOUT" ]; then
            log "$instance_name: Bootstrap timeout after ${elapsed}s"
            return 1
        fi
        
        # Show progress (extract last bootstrap percentage)
        local boot_pct=""
        boot_pct=$(printf '%s\n' "$log_status" | sed -n 's/.*Bootstrapped \([0-9][0-9]*\).*/\1/p' | tail -1 || true)
        log "$instance_name: Bootstrapping ${boot_pct:-0}% (${elapsed}s)"
    done
}

# Wait for scan completion (hard wall limit enforced by timeout around exitmap)
wait_for_scan() {
    local log_file=$1
    local analysis_dir=$2
    local instance_name=$3
    local proc_pid="${4:-}"
    local start_time=$(date +%s)
    
    while true; do
        sleep "$TOR_PROGRESS_CHECK_INTERVAL"
        
        # Check if timeout/exitmap process is still running
        if [[ -n "$proc_pid" ]]; then
            if ! is_pid_running "$proc_pid"; then
                local count=$(count_results "$analysis_dir")
                log "$instance_name: Scan finished with $count results"
                return 0
            fi
        elif ! pgrep -f "analysis-dir $analysis_dir" > /dev/null 2>&1; then
            local count=$(count_results "$analysis_dir")
            log "$instance_name: Scan finished with $count results"
            return 0
        fi
        
        local now=$(date +%s)
        local elapsed=$((now - start_time))
        local count=$(count_results "$analysis_dir")
        
        # Extract progress info from exitmap log (using Python for safe parsing)
        local probes_sent=""
        local results_breakdown=""
        local results_pct=""
        if [[ -f "$log_file" ]]; then
            # Use Python helper for safe log parsing (no shell injection risk)
            local progress_json
            progress_json=$(python3 "$DEPLOY_DIR/scripts/parse_exitmap_log.py" "$log_file" 2>/dev/null) || progress_json='{}'
            
            # Extract values from JSON using Python (safer than jq dependency)
            local probed=0 total=0 pct=0 total_ok=0 total_timeout=0 total_failed=0
            read -r probed total pct total_ok total_timeout total_failed <<< "$(python3 -c "
import json, sys
try:
    d = json.loads(sys.argv[1])
    print(d.get('probed',0), d.get('total',0), d.get('pct',0), d.get('ok',0), d.get('timeout',0), d.get('failed',0))
except Exception:
    print('0 0 0 0 0 0')
" "$progress_json" 2>/dev/null || echo '0 0 0 0 0 0')" || true
            
            if [[ "$probed" -gt 0 ]] && [[ "$total" -gt 0 ]]; then
                probes_sent="${probed}/${total} (${pct}%) probes sent"
                results_breakdown="${total_ok}ok/${total_timeout}to/${total_failed}fail"
                # Calculate percentage using Python (safe arithmetic)
                results_pct=$(python3 -c "print(f'{$count * 100 / $total:.2f}')" 2>/dev/null || echo "0.00")
            fi
        fi
        
        # Order: probes sent | results | breakdown
        if [[ -n "$probes_sent" ]]; then
            log "$instance_name: Scanning... | $probes_sent | $count/$total (${results_pct}%) probes received (${elapsed}s) | $results_breakdown"
        else
            log "$instance_name: Scanning... $count probes received (${elapsed}s)"
        fi
    done
}

# Run a single exitmap instance with bootstrap retry and wall-clock timeout
# Arguments: instance_name tor_dir analysis_dir log_file [exit_file]
run_instance() {
    local instance_name=$1
    local tor_dir=$2
    local analysis_dir=$3
    local log_file=$4
    local exit_file="${5:-}"

    if [[ ! "${SCAN_TIMEOUT:-}" =~ ^[1-9][0-9]*$ ]]; then
        log "$instance_name: Error: SCAN_TIMEOUT must be a positive integer, got: ${SCAN_TIMEOUT:-<empty>}"
        return 1
    fi

    if [[ "$log_file" != "$UNIFIED_LOG" ]]; then
        mkdir -p "$(dirname "$log_file")"
        : > "$log_file"
        : > "${log_file}.failed"
    fi

    activate_venv

    local python_bin=""
    if [[ -x "$EXITMAP_DIR/.venv/bin/python" ]]; then
        python_bin="$EXITMAP_DIR/.venv/bin/python"
    elif [[ -x "$EXITMAP_DIR/venv/bin/python" ]]; then
        python_bin="$EXITMAP_DIR/venv/bin/python"
    else
        python_bin=$(command -v python3)
    fi

    # Build command (use absolute path to exitmap)
    local -a cmd=(
        "$python_bin" "$EXITMAP_BIN" dnshealth
        -t "$tor_dir"
        --build-delay "$BUILD_DELAY"
        --delay-noise "$DELAY_NOISE"
        --analysis-dir "$analysis_dir"
    )
    
    if [[ -n "${FIRST_HOP:-}" ]]; then
        cmd+=(--first-hop "$FIRST_HOP")
    fi
    
    # Use exit file if provided (for wave/split mode)
    if [[ -n "$exit_file" ]] && [[ -f "$exit_file" ]]; then
        cmd+=(--exit-file "$exit_file")
    elif [[ "${ALL_EXITS:-true}" == "true" ]]; then
        cmd+=(--all-exits)
    fi
    
    # Track this tor directory for cleanup
    MANAGED_TOR_DIRS+=("$tor_dir")
    
    # Retry loop (retries only if Tor bootstrap itself fails before scan starts)
    for attempt in $(seq 1 "$TOR_MAX_BOOTSTRAP_RETRIES"); do
        log "$instance_name: Attempt $attempt/$TOR_MAX_BOOTSTRAP_RETRIES"

        # Preserve failed bootstrap attempt log locally so parallel retries never race on UNIFIED_LOG
        if [[ $attempt -gt 1 ]] && [[ -s "$log_file" ]] && [[ "$log_file" != "$UNIFIED_LOG" ]]; then
            cat "$log_file" >> "${log_file}.failed"
            : > "$log_file"
        fi

        # Start with clean analysis and tor directories for each attempt
        rm -rf -- "$analysis_dir"
        mkdir -p "$analysis_dir"
        prepare_tor_dir "$tor_dir"
        
        # Start exitmap under timeout in its own session/process group
        # PYTHONUNBUFFERED=1 forces immediate output so progress lines are visible in real-time
        PYTHONUNBUFFERED=1 setsid timeout -s INT -k 2m "$SCAN_TIMEOUT" "${cmd[@]}" >> "$log_file" 2>&1 &
        local pid=$!
        register_pid "$pid"
        
        # Wait for bootstrap
        if wait_for_bootstrap "$log_file" "$instance_name" "$tor_dir" "$pid"; then
            # Bootstrap succeeded, wait for timeout/exitmap to finish
            wait_for_scan "$log_file" "$analysis_dir" "$instance_name" "$pid"

            local exitmap_rc=0
            wait "$pid" || exitmap_rc=$?
            unregister_pid "$pid"
            log "$instance_name: exitmap exited with status $exitmap_rc"

            # Record any give-up warnings into the wrapper's log
            local giveup_line
            while IFS= read -r giveup_line; do
                [[ -n "$giveup_line" ]] && log "$instance_name: Give-up warning: $giveup_line"
            done < <(grep -E 'No message (from a module process|on the IPC queue) for [0-9]+ seconds' "$log_file" 2>/dev/null | grep -v 'Give-up warning:' || true)

            case "$exitmap_rc" in
                0)
                    kill_process_tree "$pid"
                    local count=$(count_results "$analysis_dir")
                    if [[ "$count" -gt 0 ]]; then
                        save_tor_cache "$tor_dir"
                        cleanup_instance "$tor_dir"
                        log "$instance_name: Success with $count results (exit=0)"
                        return 0
                    fi
                    log "$instance_name: Completed with 0 results (exit=0); discarding results"
                    cleanup_instance "$tor_dir"
                    rm -rf -- "$tor_dir" "$analysis_dir"
                    return 1
                    ;;
                124)
                    log "$instance_name: Timed out at ${SCAN_TIMEOUT}s limit; ended after SIGINT (exit=124); discarding results"
                    kill_process_tree "$pid"
                    cleanup_instance "$tor_dir"
                    rm -rf -- "$tor_dir" "$analysis_dir"
                    return 1
                    ;;
                137)
                    log "$instance_name: Timed out at ${SCAN_TIMEOUT}s limit; killed after 2m grace (exit=137); discarding results"
                    kill_process_tree "$pid"
                    cleanup_instance "$tor_dir"
                    rm -rf -- "$tor_dir" "$analysis_dir"
                    return 1
                    ;;
                *)
                    log "$instance_name: Failed (exit=$exitmap_rc); discarding results"
                    kill_process_tree "$pid"
                    cleanup_instance "$tor_dir"
                    rm -rf -- "$tor_dir" "$analysis_dir"
                    return 1
                    ;;
            esac
        fi
        
        # Bootstrap failed or timed out: signal timeout's process group and reap status
        if is_pid_running "$pid" || is_pgid_running "$pid"; then
            stop_timeout_run "$pid"
        fi
        local boot_rc=0
        wait "$pid" || boot_rc=$?
        unregister_pid "$pid"
        log "$instance_name: Bootstrap attempt $attempt/$TOR_MAX_BOOTSTRAP_RETRIES failed (exitmap exit=$boot_rc)"
        kill_process_tree "$pid"
        cleanup_instance "$tor_dir"
        rm -rf -- "$analysis_dir"
        
        if [ $attempt -lt "$TOR_MAX_BOOTSTRAP_RETRIES" ]; then
            log "$instance_name: Waiting ${RETRY_WAIT_SECONDS}s before retry..."
            sleep "$RETRY_WAIT_SECONDS"
        fi
    done
    
    log "$instance_name: Failed after $TOR_MAX_BOOTSTRAP_RETRIES attempts"
    return 1
}

# Helper: Merge analysis directories into one
# Args: merged_dir, analysis_dirs...
merge_analysis_dirs() {
    local merged_dir=$1
    shift
    local analysis_dirs=("$@")
    
    mkdir -p "$merged_dir"
    for dir in "${analysis_dirs[@]}"; do
        if [[ -d "$dir" ]]; then
            # Portable batch copy across GNU and BSD find/cp
            find "$dir" -name "dnshealth_*.json" -exec sh -c 'dst="$1"; shift; cp -- "$@" "$dst/"' _ "$merged_dir" {} + 2>/dev/null || true
        fi
    done
}

# Unified aggregation function
# Args: output_dir [--cross-validate] [--wave-stats FILE] analysis_dirs...
aggregate_results() {
    local output_dir=$1
    shift
    
    local cross_validate=false
    local wave_stats_file=""
    
    # Parse optional flags
    while [[ "${1:-}" == --* ]]; do
        case "$1" in
            --cross-validate)
                cross_validate=true
                shift
                ;;
            --wave-stats)
                wave_stats_file="$2"
                shift 2
                ;;
            *)
                break
                ;;
        esac
    done
    
    local analysis_dirs=("$@")
    local report_file="${output_dir}/dns_health_${TIMESTAMP}.json"
    local latest_report="${output_dir}/latest.json"
    local merged_dir="${TMP_DIR}/analysis_${TIMESTAMP}"
    
    # Merge all analysis directories
    merge_analysis_dirs "$merged_dir" "${analysis_dirs[@]}"
    
    local result_count=$(count_results "$merged_dir")
    if $cross_validate; then
        log "Total unique relays: $result_count"
    else
        log "Total results to aggregate: $result_count"
    fi
    
    if [[ "$result_count" -eq 0 ]]; then
        log "No results to aggregate"
        return 1
    fi
    
    # Build aggregation command
    log "Aggregating $($cross_validate && echo "with cross-validation" || echo "results")..."
    local aggregate_cmd="python3 $DEPLOY_DIR/scripts/aggregate_results.py"
    aggregate_cmd="$aggregate_cmd --input $merged_dir"
    aggregate_cmd="$aggregate_cmd --output $report_file"
    
    # Pass scan mode info based on MODE
    case "$MODE" in
        single)
            aggregate_cmd="$aggregate_cmd --scan-type single --scan-instances 1"
            ;;
        cross-validate)
            aggregate_cmd="$aggregate_cmd --scan-type cross_validate --scan-instances $INSTANCE_COUNT"
            ;;
        split)
            aggregate_cmd="$aggregate_cmd --scan-type split --scan-instances $INSTANCE_COUNT"
            ;;
    esac
    
    if $cross_validate; then
        aggregate_cmd="$aggregate_cmd --cross-validate"
        for dir in "${analysis_dirs[@]}"; do
            [[ -d "$dir" ]] && aggregate_cmd="$aggregate_cmd --source $dir"
        done
    fi
    
    [[ -f "$latest_report" ]] && aggregate_cmd="$aggregate_cmd --previous $latest_report"
    
    # Add wave stats if provided
    [[ -n "$wave_stats_file" ]] && [[ -f "$wave_stats_file" ]] && aggregate_cmd="$aggregate_cmd --wave-stats $wave_stats_file"
    
    if $aggregate_cmd --quiet; then
        log "Aggregation complete"
        if [[ -n "${CF_ANALYTICS_TOKEN:-}" && -n "${CF_ZONE_ID:-}" ]]; then  # resolver stats (non-fatal)
            sleep "${RESOLVER_STATS_DELAY:-300}"  # Cloudflare analytics rows lag a few minutes
            ( activate_venv && CF_ANALYTICS_TOKEN="$CF_ANALYTICS_TOKEN" CF_ZONE_ID="$CF_ZONE_ID" \
                python3 "$DEPLOY_DIR/scripts/resolver_stats.py" "$report_file" "$latest_report" ) >> "$UNIFIED_LOG" 2>&1 \
                || log "Resolver stats skipped"
        fi
        finalize_report "$output_dir" "$report_file" "$latest_report"
        return 0
    else
        log "Aggregation failed"
        return 1
    fi
}

# Finalize report and display summary
finalize_report() {
    local output_dir=$1
    local report_file=$2
    local latest_report=$3
    
    cp "$report_file" "$latest_report"
    
    # Update files.json manifest
    find "$output_dir" -maxdepth 1 -name "dns_health_*.json" 2>/dev/null \
        | sed 's|.*/||' \
        | sort -r \
        | head -100 \
        | python3 -c "import sys, json; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))" \
        > "$output_dir/files.json"
    
    # Display summary
    echo ""
    echo "Summary:"
    read_report_summary "$report_file" | head -8 | sed 's/^/  /'
    echo ""
}

# Cloud uploads
do_uploads() {
    local report_file="${OUTPUT_DIR}/dns_health_${TIMESTAMP}.json"
    local latest_report="${OUTPUT_DIR}/latest.json"
    
    local do_pid="" r2_pid="" do_exit=0 r2_exit=0
    local r2_result_file=""

    # When both R2 and DO run in parallel, R2 takes the primary daily local backup
    # and signals its result before DO runs local backup or overwrites live content.
    if [[ "${DO_ENABLED:-false}" == "true" && "${R2_ENABLED:-false}" == "true" ]]; then
        if [[ -x "$DEPLOY_DIR/scripts/upload-r2.sh" && -x "$DEPLOY_DIR/scripts/upload-do.sh" ]]; then
            r2_result_file=$(mktemp "${TMP_DIR:-/tmp}/exitmap-r2-local-backup.XXXXXX" 2>/dev/null || echo "")
        fi
    fi

    if [[ "${DO_ENABLED:-false}" == "true" ]] && [[ -x "$DEPLOY_DIR/scripts/upload-do.sh" ]]; then
        log "Uploading to DigitalOcean Spaces..."
        if [[ "${R2_ENABLED:-false}" == "true" && -n "$r2_result_file" ]]; then
            EXITMAP_PRIMARY_LOCAL_BACKUP_RESULT_FILE="$r2_result_file" "$DEPLOY_DIR/scripts/upload-do.sh" &
        else
            "$DEPLOY_DIR/scripts/upload-do.sh" &
        fi
        do_pid=$!
    fi
    
    if [[ "${R2_ENABLED:-false}" == "true" ]] && [[ -x "$DEPLOY_DIR/scripts/upload-r2.sh" ]]; then
        log "Uploading to Cloudflare R2..."
        (
            r2_rc=0
            EXITMAP_LOCAL_BACKUP_RESULT_FILE="$r2_result_file" "$DEPLOY_DIR/scripts/upload-r2.sh" || r2_rc=$?
            if [[ -n "$r2_result_file" && ! -s "$r2_result_file" ]]; then
                printf 'failed\n' > "${r2_result_file}.tmp.$$" 2>/dev/null &&
                    mv -f -- "${r2_result_file}.tmp.$$" "$r2_result_file" 2>/dev/null ||
                    rm -f -- "${r2_result_file}.tmp.$$" 2>/dev/null || true
            fi
            exit "$r2_rc"
        ) &
        r2_pid=$!
    fi

    if [[ -n "$do_pid" ]]; then
        wait "$do_pid" || do_exit=$?
        if [[ $do_exit -ne 0 ]]; then
            log "DO upload failed (PID $do_pid, exit $do_exit)"
        fi
    fi

    if [[ -n "$r2_pid" ]]; then
        wait "$r2_pid" || r2_exit=$?
        if [[ $r2_exit -ne 0 ]]; then
            log "R2 upload failed (PID $r2_pid, exit $r2_exit)"
        fi
    fi

    if [[ -n "$r2_result_file" ]]; then
        rm -f -- "$r2_result_file"
    fi
}

# Helper: Start N parallel instances
# Sets global arrays: INSTANCE_PIDS, INSTANCE_ANALYSIS_DIRS, INSTANCE_LOGS
# Args: mode_prefix instance_count [use_exit_files]
start_parallel_instances() {
    local mode_prefix=$1
    local n=$2
    local use_exit_files=${3:-false}
    
    INSTANCE_PIDS=()
    INSTANCE_ANALYSIS_DIRS=()
    INSTANCE_LOGS=()
    
    for i in $(seq 1 $n); do
        local tor_dir="$TMP_DIR/exitmap_tor_$i"
        local analysis_dir="${TMP_DIR}/analysis_${TIMESTAMP}_${mode_prefix}$i"
        # Temp log for progress tracking (merged into unified log after completion)
        local log_file="$TMP_DIR/exitmap_${TIMESTAMP}_${mode_prefix}$i.log"
        : > "$log_file"
        
        INSTANCE_ANALYSIS_DIRS+=("$analysis_dir")
        INSTANCE_LOGS+=("$log_file")
        
        if $use_exit_files; then
            local exit_file="${FPS_BASE}.$i"
            (run_instance "${mode_prefix}Instance$i" "$tor_dir" "$analysis_dir" "$log_file" "$exit_file") &
        else
            (run_instance "${mode_prefix}Instance$i" "$tor_dir" "$analysis_dir" "$log_file") &
        fi
        INSTANCE_PIDS+=($!)
        
        # Stagger starts to avoid thundering herd
        [[ $i -lt $n ]] && sleep "$INSTANCE_STAGGER_DELAY"
    done
    
    log "Started $n ${mode_prefix} instances (PIDs: ${INSTANCE_PIDS[*]})"
}

# Helper: Wait for all parallel instances to complete
# Returns 0 if any succeeded, 1 if all failed
# Populates SUCCEEDED_INSTANCE_ANALYSIS_DIRS with exit=0 dirs
# Also merges instance logs into unified log
wait_parallel_instances() {
    local mode_prefix=$1
    local any_success=false
    SUCCEEDED_INSTANCE_ANALYSIS_DIRS=()
    
    for i in "${!INSTANCE_PIDS[@]}"; do
        local exit_code=0
        wait "${INSTANCE_PIDS[$i]}" || exit_code=$?
        log "${mode_prefix}Instance$((i+1)) wrapper exit: $exit_code"
        if [[ $exit_code -eq 0 ]]; then
            any_success=true
            SUCCEEDED_INSTANCE_ANALYSIS_DIRS+=("${INSTANCE_ANALYSIS_DIRS[$i]}")
        else
            rm -rf -- "${INSTANCE_ANALYSIS_DIRS[$i]}"
        fi
    done
    
    # Merge instance logs into unified log and clean up
    for log_file in "${INSTANCE_LOGS[@]:-}"; do
        [[ -n "$log_file" ]] && flush_instance_log "$log_file"
    done
    INSTANCE_LOGS=()
    
    $any_success
}

# Mode: Single instance
run_single() {
    local tor_dir="$TMP_DIR/exitmap_tor"
    local analysis_dir="${TMP_DIR}/analysis_${TIMESTAMP}"
    local log_file="${TMP_DIR}/exitmap_single_${TIMESTAMP}.log"
    : > "$log_file"
    
    log "=== Single Instance Mode ==="
    
    local run_rc=0
    run_instance "Instance" "$tor_dir" "$analysis_dir" "$log_file" || run_rc=$?
    flush_instance_log "$log_file"

    if [[ $run_rc -eq 0 ]]; then
        if aggregate_results "$OUTPUT_DIR" "$analysis_dir"; then
            do_uploads
            return 0
        fi
        return 1
    else
        rm -rf -- "$analysis_dir"
        return 1
    fi
}

# =============================================================================
# WAVE-BASED CROSS-VALIDATION
# =============================================================================

# Wave configuration (from config.env)
WAVE_BATCH_SIZE="${WAVE_BATCH_SIZE:-0}"
WAVE_MAX_RETRIES="${WAVE_MAX_RETRIES:-2}"

# Global for tracking wave retry count
WAVE_RETRY_COUNT=0

# Log wave progress with memory and process counts
log_wave_progress() {
    local wave=$1
    local phase=$2  # "start" or "end"
    local mem_used=$(free -m | awk '/^Mem:/ {print $3}')
    local mem_total=$(free -m | awk '/^Mem:/ {print $2}')
    local proc_count=$(pgrep -c -f "exitmap" 2>/dev/null || echo 0)
    log "Wave $wave ($phase): Memory ${mem_used}MB/${mem_total}MB, Processes: $proc_count"
}

# Get all exit fingerprints via temporary Tor bootstrap
# Args: output_file
get_all_fingerprints() {
    local output_file=$1
    
    log "Bootstrapping Tor to get relay list..."
    local temp_tor_dir="$TMP_DIR/exitmap_tor_temp"
    local temp_log="$TMP_DIR/bootstrap_temp_${TIMESTAMP}.log"
    
    prepare_tor_dir "$temp_tor_dir"
    activate_venv
    
    # Quick bootstrap to get consensus
    local boot_rc=0
    python3 -c "
import stem.process
import os
import sys

tor_dir = '$temp_tor_dir'
os.makedirs(tor_dir, exist_ok=True)

try:
    tor_process = stem.process.launch_tor_with_config(
        config={
            'DataDirectory': tor_dir,
            'ControlPort': 'auto',
            'SocksPort': 'auto',
        },
        init_msg_handler=lambda line: print(line) if 'Bootstrapped' in line else None,
        timeout=120,
        take_ownership=True,
    )
    print('Tor bootstrapped successfully')
    tor_process.kill()
except Exception as e:
    print(f'Bootstrap failed: {e}', file=sys.stderr)
    sys.exit(1)
" > "$temp_log" 2>&1 || boot_rc=$?
    
    if [[ $boot_rc -ne 0 ]]; then
        log "Failed to bootstrap Tor for relay list"
        [[ -f "$temp_log" ]] && cat "$temp_log"
        rm -f -- "$temp_log"
        cleanup_instance "$temp_tor_dir"
        return 1
    fi
    rm -f -- "$temp_log"
    
    # Extract fingerprints to single file
    local result=0
    python3 "$DEPLOY_DIR/scripts/get_exit_fingerprints.py" \
        "$temp_tor_dir" \
        --output "$output_file" \
        $([[ "${ALL_EXITS:-true}" == "true" ]] && echo "--all-exits" || echo "") || result=$?
    
    cleanup_instance "$temp_tor_dir"
    
    if [[ $result -ne 0 ]] || [[ ! -f "$output_file" ]]; then
        log "Failed to extract fingerprints"
        return 1
    fi
    
    local count=$(wc -l < "$output_file")
    log "Found $count exit relays"
    return 0
}

# Run a single wave (all N instances scan the wave's fingerprints)
# Args: wave_num total_waves wave_file instance_count
# Returns: 0 on success, 1 on failure
run_single_wave() {
    local wave=$1
    local total_waves=$2
    local wave_file=$3
    local n=$4
    
    local wave_relay_count
    wave_relay_count=$(wc -l < "$wave_file" | tr -d '[:space:]')
    log "=== Wave $wave/$total_waves ($wave_relay_count relays) ==="
    log_wave_progress "$wave" "start"
    
    local wave_start=$(date +%s)
    
    # Start N instances for this wave
    WAVE_INSTANCE_PIDS=()
    WAVE_INSTANCE_ANALYSIS_DIRS=()
    WAVE_INSTANCE_LOGS=()
    
    for i in $(seq 1 $n); do
        local tor_dir="$TMP_DIR/exitmap_tor_w${wave}_$i"
        local analysis_dir="${TMP_DIR}/analysis_${TIMESTAMP}_cv${i}_w${wave}"
        local log_file="$TMP_DIR/exitmap_${TIMESTAMP}_cv${i}_w${wave}.log"
        : > "$log_file"
        
        WAVE_INSTANCE_ANALYSIS_DIRS+=("$analysis_dir")
        WAVE_INSTANCE_LOGS+=("$log_file")
        
        # Each instance scans the same wave file (all instances = cross-validation)
        (run_instance "cv${i}_w${wave}" "$tor_dir" "$analysis_dir" "$log_file" "$wave_file") &
        WAVE_INSTANCE_PIDS+=($!)
        
        # Stagger starts
        [[ $i -lt $n ]] && sleep "$INSTANCE_STAGGER_DELAY"
    done
    
    log "Wave $wave: Started $n instances (PIDs: ${WAVE_INSTANCE_PIDS[*]})"
    
    # Wait for all instances in this wave; retain results only from exit=0 runs
    local any_success=false
    local -a succeeded_dirs=()
    for i in "${!WAVE_INSTANCE_PIDS[@]}"; do
        local exit_code=0
        wait "${WAVE_INSTANCE_PIDS[$i]}" || exit_code=$?
        log "cv$((i+1))_w${wave}: wrapper exit: $exit_code"
        if [[ $exit_code -eq 0 ]]; then
            any_success=true
            succeeded_dirs+=("${WAVE_INSTANCE_ANALYSIS_DIRS[$i]}")
        else
            rm -rf -- "${WAVE_INSTANCE_ANALYSIS_DIRS[$i]}"
        fi
    done
    
    # Merge instance logs into unified log
    for log_file in "${WAVE_INSTANCE_LOGS[@]:-}"; do
        [[ -n "$log_file" ]] && flush_instance_log "$log_file"
    done
    WAVE_INSTANCE_LOGS=()
    
    local wave_end=$(date +%s)
    local wave_duration=$((wave_end - wave_start))
    
    log_wave_progress "$wave" "end"
    log "Wave $wave completed in ${wave_duration}s"
    
    # Accumulate analysis dirs and wave stats ONLY when at least one instance succeeded
    if $any_success && [[ ${#succeeded_dirs[@]} -gt 0 ]]; then
        ALL_WAVE_ANALYSIS_DIRS+=("${succeeded_dirs[@]}")
        echo "{\"wave\": $wave, \"relays\": $wave_relay_count, \"duration_sec\": $wave_duration, \"retries\": ${WAVE_RETRY_COUNT:-0}, \"batch_size\": $WAVE_BATCH_SIZE}" >> "$WAVE_STATS_FILE"
        return 0
    fi
    return 1
}

# Run a wave with retry logic
# Args: wave_num total_waves wave_file instance_count
run_wave_with_retry() {
    local wave=$1
    local total_waves=$2
    local wave_file=$3
    local n=$4
    local max_retries=${WAVE_MAX_RETRIES:-2}
    
    WAVE_RETRY_COUNT=0
    
    while true; do
        if run_single_wave "$wave" "$total_waves" "$wave_file" "$n"; then
            return 0
        fi
        
        WAVE_RETRY_COUNT=$((WAVE_RETRY_COUNT + 1))
        if [[ $WAVE_RETRY_COUNT -ge $max_retries ]]; then
            log "Wave $wave failed after $WAVE_RETRY_COUNT retries"
            return 1
        fi
        
        log "Wave $wave failed, retry $WAVE_RETRY_COUNT/$max_retries in ${RETRY_WAIT_SECONDS}s..."
        sleep "$RETRY_WAIT_SECONDS"
    done
}

# Wave-based cross-validation mode
# Args: instance_count
run_cross_validate_waves() {
    local n=$1
    
    log "=== Wave-Based Cross-Validation Mode ==="
    log "Instances: $n, Batch size: $WAVE_BATCH_SIZE relays/wave"
    
    # Get all fingerprints
    local fps_all="${TMP_DIR}/exitmap_fps_all_${TIMESTAMP}"
    if ! get_all_fingerprints "$fps_all"; then
        log "Failed to get relay fingerprints"
        return 1
    fi
    
    local total_relays
    total_relays=$(wc -l < "$fps_all" | tr -d '[:space:]')
    local total_waves=$(( (total_relays + WAVE_BATCH_SIZE - 1) / WAVE_BATCH_SIZE ))
    
    log "Processing $total_relays relays in $total_waves waves of $WAVE_BATCH_SIZE"
    
    # Initialize wave stats file
    WAVE_STATS_FILE="$TMP_DIR/wave_stats_${TIMESTAMP}.jsonl"
    : > "$WAVE_STATS_FILE"
    
    # Initialize global array for all analysis directories
    ALL_WAVE_ANALYSIS_DIRS=()
    
    local waves_succeeded=0
    local waves_failed=0
    
    # Process each wave
    for wave in $(seq 1 $total_waves); do
        local start_line=$(( (wave - 1) * WAVE_BATCH_SIZE + 1 ))
        local end_line=$(( wave * WAVE_BATCH_SIZE ))
        
        # Extract this wave's fingerprints
        local wave_file="${TMP_DIR}/exitmap_fps_wave${wave}_${TIMESTAMP}"
        sed -n "${start_line},${end_line}p" "$fps_all" > "$wave_file"
        
        if run_wave_with_retry "$wave" "$total_waves" "$wave_file" "$n"; then
            waves_succeeded=$((waves_succeeded + 1))
        else
            waves_failed=$((waves_failed + 1))
        fi
        
        # Clean up wave file
        rm -f "$wave_file"
    done
    
    # Clean up fingerprints file
    rm -f "$fps_all"
    
    log "=== Wave Summary ==="
    log "Waves succeeded: $waves_succeeded/$total_waves"
    [[ $waves_failed -gt 0 ]] && log "Waves failed: $waves_failed"
    
    # Aggregate all results with cross-validation
    local agg_rc=1
    if [[ $waves_succeeded -gt 0 && ${#ALL_WAVE_ANALYSIS_DIRS[@]} -gt 0 ]]; then
        if aggregate_results "$OUTPUT_DIR" --cross-validate --wave-stats "$WAVE_STATS_FILE" "${ALL_WAVE_ANALYSIS_DIRS[@]}"; then
            rm -f -- "$WAVE_STATS_FILE"
            do_uploads
            return 0
        fi
    else
        log "No results to aggregate"
    fi
    rm -f -- "$WAVE_STATS_FILE"
    return "$agg_rc"
}

# Mode: Cross-validation (N instances scan ALL relays)
run_cross_validate() {
    local n=$INSTANCE_COUNT
    log "=== Cross-Validation Mode ($n instances) ==="
    log "Each instance scans ALL relays. A relay passes only when no probe returned a wrong IP."
    
    # Use wave-based mode if WAVE_BATCH_SIZE > 0
    if [[ "${WAVE_BATCH_SIZE:-0}" -gt 0 ]]; then
        run_cross_validate_waves "$n"
        return $?
    fi
    
    # Original all-at-once mode
    start_parallel_instances "cv" "$n" false
    local any_success=false
    wait_parallel_instances "CV-" && any_success=true
    
    if $any_success && [[ ${#SUCCEEDED_INSTANCE_ANALYSIS_DIRS[@]} -gt 0 ]] && aggregate_results "$OUTPUT_DIR" --cross-validate "${SUCCEEDED_INSTANCE_ANALYSIS_DIRS[@]}"; then
        do_uploads
        return 0
    fi
    return 1
}

# Mode: Split (divide relays among N instances)
run_split() {
    local n=$INSTANCE_COUNT
    log "=== Split Mode ($n instances) ==="
    log "Dividing relays among $n instances for parallel scanning."
    
    # First, bootstrap a temporary Tor to get the relay list
    log "Bootstrapping Tor to get relay list..."
    local temp_tor_dir="$TMP_DIR/exitmap_tor_temp"
    local temp_log="$TMP_DIR/bootstrap_temp_${TIMESTAMP}.log"
    
    prepare_tor_dir "$temp_tor_dir"
    activate_venv
    
    # Quick bootstrap to get consensus
    local boot_rc=0
    python3 -c "
import stem.process
import os
import sys

tor_dir = '$temp_tor_dir'
os.makedirs(tor_dir, exist_ok=True)

try:
    tor_process = stem.process.launch_tor_with_config(
        config={
            'DataDirectory': tor_dir,
            'ControlPort': 'auto',
            'SocksPort': 'auto',
        },
        init_msg_handler=lambda line: print(line) if 'Bootstrapped' in line else None,
        timeout=120,
        take_ownership=True,
    )
    print('Tor bootstrapped successfully')
    tor_process.kill()
except Exception as e:
    print(f'Bootstrap failed: {e}', file=sys.stderr)
    sys.exit(1)
" > "$temp_log" 2>&1 || boot_rc=$?
    
    if [[ $boot_rc -ne 0 ]]; then
        log "Failed to bootstrap Tor for relay list"
        [[ -f "$temp_log" ]] && cat "$temp_log"
        rm -f -- "$temp_log"
        cleanup_instance "$temp_tor_dir"
        return 1
    fi
    rm -f -- "$temp_log"
    
    # Extract and split fingerprints (set global FPS_BASE for helper)
    FPS_BASE="${TMP_DIR}/exitmap_fps_${TIMESTAMP}"
    log "Extracting and splitting relay fingerprints..."
    local fp_rc=0
    python3 "$DEPLOY_DIR/scripts/get_exit_fingerprints.py" \
        "$temp_tor_dir" \
        --output "$FPS_BASE" \
        --split "$n" \
        $([[ "${ALL_EXITS:-true}" == "true" ]] && echo "--all-exits" || echo "") || fp_rc=$?
    
    cleanup_instance "$temp_tor_dir"
    if [[ $fp_rc -ne 0 ]]; then
        log "Failed to extract split fingerprints"
        rm -f -- "${FPS_BASE}".* 2>/dev/null || true
        return 1
    fi
    
    # Verify split files exist
    for i in $(seq 1 $n); do
        if [[ ! -f "${FPS_BASE}.$i" ]]; then
            log "Split file ${FPS_BASE}.$i not found"
            rm -f -- "${FPS_BASE}".* 2>/dev/null || true
            return 1
        fi
        local count=$(wc -l < "${FPS_BASE}.$i")
        log "Split $i: $count relays"
    done
    
    # Start instances with exit files
    start_parallel_instances "split" "$n" true
    local any_success=false
    wait_parallel_instances "Split-" && any_success=true
    
    # Clean up split files
    rm -f -- "${FPS_BASE}".* 2>/dev/null || true
    
    if ! $any_success || [[ ${#SUCCEEDED_INSTANCE_ANALYSIS_DIRS[@]} -ne $n ]]; then
        log "Split mode incomplete: ${#SUCCEEDED_INSTANCE_ANALYSIS_DIRS[@]}/$n instances succeeded; discarding partial results"
        local d
        for d in "${SUCCEEDED_INSTANCE_ANALYSIS_DIRS[@]:-}"; do
            [[ -n "$d" ]] && rm -rf -- "$d"
        done
        return 1
    fi

    if aggregate_results "$OUTPUT_DIR" "${SUCCEEDED_INSTANCE_ANALYSIS_DIRS[@]}"; then
        do_uploads
        return 0
    fi
    return 1
}

get_file_size_bytes() {
    local file=$1
    if stat -c '%s' "$file" >/dev/null 2>&1; then
        stat -c '%s' "$file"
    elif stat -f '%z' "$file" >/dev/null 2>&1; then
        stat -f '%z' "$file"
    else
        wc -c < "$file" | tr -d '[:space:]'
    fi
}

# Copy-truncate rotation preserves the open file descriptor used by cron redirects (>>)
# and leaves the original log intact if staging, compression, or archive installation fails.
rotate_log_copytruncate() {
    local log_file=$1
    local max_bytes=$2
    local keep_archives=$3

    [[ -f "$log_file" && ! -L "$log_file" ]] || return 0
    local size
    size=$(get_file_size_bytes "$log_file")
    [[ "$size" =~ ^[0-9]+$ ]] || return 0
    [[ "$size" -ge "$max_bytes" ]] || return 0

    local staging="${log_file}.1.tmp.$$"
    if ! cp -- "$log_file" "$staging" || ! gzip -f -- "$staging"; then
        rm -f -- "$staging" "${staging}.gz" 2>/dev/null || true
        log "Warning: Failed to stage/compress log rotation for $(basename "$log_file"); original log left intact"
        return 0
    fi

    local i prev
    for ((i = keep_archives; i >= 2; i--)); do
        prev=$((i - 1))
        if [[ -f "${log_file}.${prev}.gz" ]]; then
            mv -f -- "${log_file}.${prev}.gz" "${log_file}.${i}.gz"
        fi
    done

    if mv -f -- "${staging}.gz" "${log_file}.1.gz"; then
        : > "$log_file"
        log "Rotated log: $(basename "$log_file") (${size} bytes)"
    else
        log "Warning: Failed to install ${log_file}.1.gz (staged archive preserved at ${staging}.gz); original log left intact"
    fi
}

maintain_logs() {
    local compress_days="${LOG_COMPRESS_DAYS:-30}"
    local max_bytes="${CRON_LOG_MAX_BYTES:-33554432}"
    local keep_archives="${CRON_LOG_ARCHIVES:-3}"
    local current_log_name
    current_log_name=$(basename "${UNIFIED_LOG:-validation_active.log}")

    if [[ ! "$compress_days" =~ ^[0-9]+$ ]]; then
        log "Warning: Invalid LOG_COMPRESS_DAYS=$compress_days; skipping validation log compression"
    elif [[ -d "$LOG_DIR" ]]; then
        local compressed_count=0 old_log
        while IFS= read -r -d '' old_log; do
            if gzip -9 -- "$old_log" 2>/dev/null; then
                ((compressed_count++)) || true
            fi
        done < <(find "$LOG_DIR" -maxdepth 1 -type f -name 'validation_*.log' ! -name "$current_log_name" -mtime "+${compress_days}" -print0 2>/dev/null)
        if [[ $compressed_count -gt 0 ]]; then
            log "Compressed $compressed_count validation log(s) older than ${compress_days} days"
        fi
    fi

    if [[ ! "$max_bytes" =~ ^[1-9][0-9]*$ ]] || [[ ! "$keep_archives" =~ ^[1-9][0-9]*$ ]]; then
        log "Warning: Invalid CRON_LOG_MAX_BYTES/CRON_LOG_ARCHIVES; skipping cron log rotation"
        return 0
    fi

    if [[ -d "$LOG_DIR" ]]; then
        rotate_log_copytruncate "$LOG_DIR/cron.log" "$max_bytes" "$keep_archives"
        rotate_log_copytruncate "$LOG_DIR/prune.log" "$max_bytes" "$keep_archives"
    fi
}

# Validate runner config and external dependencies before starting a scan
validate_runner_config() {
    if [[ ! "${SCAN_TIMEOUT:-}" =~ ^[1-9][0-9]*$ ]]; then
        echo "Error: SCAN_TIMEOUT must be a positive integer, got: ${SCAN_TIMEOUT:-<empty>}" >&2
        return 1
    fi
    local cmd
    for cmd in timeout setsid; do
        if ! command -v "$cmd" >/dev/null 2>&1; then
            echo "Error: Required command '$cmd' not found in PATH" >&2
            return 1
        fi
    done
}

# Main entry point
main() {
    validate_runner_config

    mkdir -p "$OUTPUT_DIR" "$LOG_DIR" "$TMP_DIR"
    if [[ ! -k "$TMP_DIR" ]]; then
        chmod 700 "$TMP_DIR"
    fi
    
    acquire_lock
    # Trap EXIT and common signals to ensure cleanup on any termination
    trap cleanup_all EXIT INT TERM HUP
    
    # Log system and configuration info for debugging
    log "=============================================="
    log "DNS Health Validation"
    log "=============================================="
    log "Started: $(date -Iseconds 2>/dev/null || date '+%Y-%m-%dT%H:%M:%S%z')"
    log "Hostname: $(hostname)"
    log "Mode: $MODE"
    if [[ "$MODE" != "single" ]]; then
        log "Instances: $INSTANCE_COUNT"
    fi
    log ""
    log "=== Configuration ==="
    log "EXITMAP_DIR: $EXITMAP_DIR"
    log "OUTPUT_DIR: $OUTPUT_DIR"
    log "BUILD_DELAY: $BUILD_DELAY"
    log "DELAY_NOISE: $DELAY_NOISE"
    log "ALL_EXITS: ${ALL_EXITS:-true}"
    log "FIRST_HOP: ${FIRST_HOP:-<random>}"
    log "RELIABLE_FIRST_HOP: ${RELIABLE_FIRST_HOP:-false}"
    log "TOR_BOOTSTRAP_TIMEOUT: ${TOR_BOOTSTRAP_TIMEOUT}s"
    log "TOR_MAX_BOOTSTRAP_RETRIES: $TOR_MAX_BOOTSTRAP_RETRIES"
    log "TOR_PROGRESS_CHECK_INTERVAL: ${TOR_PROGRESS_CHECK_INTERVAL}s"
    log "SCAN_TIMEOUT: ${SCAN_TIMEOUT}s"
    if [[ "$MODE" != "single" ]] && [[ "${MAX_PENDING_CIRCUITS:-128}" -lt 128 ]]; then
        log "MAX_PENDING_CIRCUITS: ${MAX_PENDING_CIRCUITS} (auto-scaled for $INSTANCE_COUNT instances)"
    else
        log "MAX_PENDING_CIRCUITS: ${MAX_PENDING_CIRCUITS:-128}"
    fi
    log "DNS_WILDCARD_DOMAIN: ${DNS_WILDCARD_DOMAIN:-tor.exit.validator.1aeo.com}"
    log "DNS_EXPECTED_IP: ${DNS_EXPECTED_IP:-64.65.4.1}"
    log "DNS_QUERY_TIMEOUT: ${DNS_QUERY_TIMEOUT:-45}s"
    
    # Log git version if available (single git command)
    if command -v git &>/dev/null && [[ -d "$EXITMAP_DIR/.git" ]]; then
        local git_info=$(cd "$EXITMAP_DIR" && git log -1 --format="%D|%h" 2>/dev/null)
        local git_dirty=$(cd "$EXITMAP_DIR" && git diff --quiet 2>/dev/null && echo "" || echo " (dirty)")
        local git_branch=${git_info%%,*}  # First ref (usually HEAD -> branch)
        git_branch=${git_branch#HEAD -> }  # Remove "HEAD -> " prefix
        local git_hash=${git_info#*|}
        log "Git: ${git_branch:-detached} @ ${git_hash:-unknown}$git_dirty"
    fi
    log "=============================================="
    
    local start_time=$(date +%s)
    local exit_code=0
    
    case "$MODE" in
        single)
            run_single || exit_code=$?
            ;;
        cross-validate)
            run_cross_validate || exit_code=$?
            ;;
        split)
            run_split || exit_code=$?
            ;;
        *)
            log "Unknown mode: $MODE"
            exit 1
            ;;
    esac
    
    # Prune old backups and maintain logs on success (non-fatal)
    if [[ $exit_code -eq 0 ]]; then
        if [[ -x "$DEPLOY_DIR/scripts/prune-backups.sh" ]]; then
            "$DEPLOY_DIR/scripts/prune-backups.sh" >> "$LOG_DIR/prune.log" 2>&1 || true
        fi
        maintain_logs || true
    fi
    
    local end_time=$(date +%s)
    local duration=$((end_time - start_time))
    
    # Cleanup old analysis directories (keep last 3)
    if [[ "${CLEANUP_OLD:-true}" == "true" ]]; then
        local keep_count="${ANALYSIS_KEEP_COUNT:-3}"
        local dirs_to_remove=$(ls -dt "$TMP_DIR"/analysis_* 2>/dev/null | tail -n +$((keep_count + 1)))
        if [[ -n "$dirs_to_remove" ]]; then
            echo "$dirs_to_remove" | xargs rm -rf 2>/dev/null || true
            log "Cleaned up old analysis directories (keeping last $keep_count)"
        fi
    fi
    
    log "=============================================="
    log "=== Run Complete ==="
    log "=============================================="
    log "Duration: ${duration}s ($((duration / 60))m $((duration % 60))s)"
    log "Exit code: $exit_code"
    log "Ended: $(date -Iseconds 2>/dev/null || date '+%Y-%m-%dT%H:%M:%S%z')"
    
    # Log final statistics only if this run produced a new report
    local this_run_report="${OUTPUT_DIR}/dns_health_${TIMESTAMP}.json"
    if [[ -f "$this_run_report" ]]; then
        log ""
        log "=== Final Results ==="
        read_report_summary "$this_run_report" | while read line; do log "$line"; done
        log ""
        log "Report: $this_run_report"
        log "Latest: $OUTPUT_DIR/latest.json"
    elif [[ $exit_code -ne 0 ]]; then
        log ""
        log "=== No Results ==="
        log "Run failed without producing results."
    fi
    
    log "=============================================="
    
    # Unified log is kept at: $UNIFIED_LOG
    
    exit $exit_code
}

if [[ "${EXITMAP_TEST_MODE:-0}" != "1" ]]; then
    main "$@"
fi
