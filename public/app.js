/**
 * Tor Exit DNS Health Dashboard - Application JavaScript
 * Extracted from index.html for CSP compliance (no unsafe-inline)
 */

// Failures table state
const failuresPerPage = 25;
let allFailures = [];
const getTorMetricsUrl = (fp) => fp ? `https://metrics.1aeo.com/relay/${fp}/` : '#';

// All circuit failure type keys (for extracting from metadata)
const CIRCUIT_FAILURE_TYPES = [
    'circuit_timeout', 'circuit_destroyed', 'circuit_channel_closed',
    'circuit_connect_failed', 'circuit_no_path', 'circuit_resource_limit',
    'circuit_hibernating', 'circuit_finished', 'circuit_connection_closed',
    'circuit_io_error', 'circuit_protocol_error', 'circuit_internal_error',
    'circuit_requested', 'circuit_no_service', 'circuit_measurement_expired',
    'circuit_guard_limit', 'circuit_failed'
];

// Shares (percent) of categories that together cover every lookup, as whole tenths of a percent
// that add up to exactly 1000 (largest remainder, ties to the earlier key), so rounded rows still
// sum to 100.0%. null when a share is missing or they do not total about 100%; callers then round
// each share on its own.
function roundSharesToTotal(keys, share) {
    const values = keys.map((key) => share[key]);
    if (!values.every((v) => typeof v === 'number' && Number.isFinite(v) && v >= 0)) return null;
    const total = values.reduce((sum, v) => sum + v, 0);
    if (Math.abs(total - 100) > 0.5) return null;
    const exact = values.map((v) => Math.round(v * 1000 / total * 1e6) / 1e6);
    const tenths = exact.map((v) => Math.floor(v));
    let left = 1000 - tenths.reduce((sum, t) => sum + t, 0);
    exact.map((v, i) => [v - tenths[i], i])
        .sort((a, b) => b[0] - a[0] || a[1] - b[1])
        .forEach(([, i]) => { if (left > 0) { tenths[i] += 1; left -= 1; } });
    return Object.fromEntries(keys.map((key, i) => [key, tenths[i]]));
}

// Load latest.json and render the summary panel (counts, configuration, timing, resolvers, failures)
async function loadStats() {
    const contentEl = document.getElementById('results-content');
    const timestampEl = document.getElementById('scan-timestamp');
    
    try {
        const response = await fetch('/latest.json');
        if (!response.ok) throw new Error('Failed to fetch');
        
        const data = await response.json();
        const meta = data.metadata || {};
        const scan = meta.scan || {};
        const cv = meta.cross_validation || {};
        
        // Relay counts (new field names)
        const consensusRelays = meta.consensus_relays || 0;
        const testedRelays = meta.tested_relays || 0;
        const unreachableRelays = meta.unreachable_relays || 0;
        const dnsSuccess = meta.dns_success || 0;
        const dnsSuccessRate = meta.dns_success_rate_percent || 0;
        const reachabilityRate = meta.reachability_rate_percent || 100;
        
        // Calculate DNS errors (from dns_* fields)
        const dnsErrorCount = (meta.dns_timeout || 0) + (meta.dns_fail || 0) + 
                              (meta.dns_wrong_ip || 0) + (meta.dns_socks_error || 0) + 
                              (meta.dns_network_error || 0) + (meta.dns_exception || 0) + 
                              (meta.dns_error || 0);
        
        // Update timestamp in header
        if (meta.timestamp) {
            timestampEl.textContent = formatTimestamp(meta.timestamp);
        }
        
        // Build the unified content
        let html = `
            <!-- Key Metrics -->
            <div class="metrics-grid">
                <div class="metric-item">
                    <div class="metric-value info">${consensusRelays.toLocaleString()}</div>
                    <div class="metric-label">Consensus Exit Relays</div>
                </div>
                <div class="metric-item">
                    <div class="metric-value ${reachabilityRate >= 90 ? 'success' : reachabilityRate >= 75 ? 'warning' : 'error'}">${testedRelays.toLocaleString()}</div>
                    <div class="metric-label">DNS Tested (${reachabilityRate.toFixed(1)}%)</div>
                </div>
                <div class="metric-item">
                    <div class="metric-value ${dnsSuccessRate >= 95 ? 'success' : dnsSuccessRate >= 80 ? 'warning' : 'error'}">${dnsSuccess.toLocaleString()}</div>
                    <div class="metric-label">DNS Success (${dnsSuccessRate.toFixed(1)}%)</div>
                </div>
                <div class="metric-item">
                    <div class="metric-value error">${dnsErrorCount.toLocaleString()}</div>
                    <div class="metric-label">DNS Errors</div>
                </div>
                <div class="metric-item">
                    <div class="metric-value error">${unreachableRelays.toLocaleString()}</div>
                    <div class="metric-label">Unreachable Relays</div>
                </div>
            </div>
        `;
        
        // Row 1: Configuration
        const configItems = [];
        
        // Determine validation mode from scan.type
        let validationMode = 'Single Instance';
        const scanType = scan.type || 'single';
        const scanInstances = scan.instances || 1;
        if (scanType === 'cross_validate') {
            validationMode = `Cross Validation (${scanInstances} instances)`;
        } else if (scanType === 'split') {
            validationMode = `Split (${scanInstances} instances)`;
        }
        configItems.push(`<span class="detail-label">Scan Mode:</span> <span class="detail-value">${validationMode}</span>`);
        
        // DNS Validation Type (wildcard, etc.)
        configItems.push(`<span class="detail-label">DNS Type:</span> <span class="detail-value">${meta.mode || 'wildcard'}</span>`);
        
        if (scanType === 'cross_validate' && cv.relays_improved) {
            configItems.push(`<span class="detail-label">Relays Recovered:</span> <span class="detail-value">${cv.relays_improved.toLocaleString()}</span>`);
        }
        if (cv.wrong_ip_partial) {
            configItems.push(`<span class="detail-label">Wrong IP Partial:</span> <span class="detail-value">${Number(cv.wrong_ip_partial).toLocaleString()}</span>`);
        }
        
        html += `
            <div class="details-row">
                <div class="detail-item">
                    <span class="detail-label" style="color: var(--aeo-green);">⚙️ Configuration:</span>
                </div>
                ${configItems.map(d => `<div class="detail-item">${d}</div>`).join('')}
            </div>
        `;
        
        // Row 2: Results breakdown - hierarchical DNS and Circuit errors
        const statusColors = {
            success: 'var(--status-success)',
            dns_timeout: 'var(--status-warning)',
            dns_fail: 'var(--status-error)',
            dns_exception: 'var(--aeo-text-muted)',
            dns_wrong_ip: 'var(--status-purple)',
            dns_socks_error: 'var(--aeo-text-muted)',
            dns_network_error: 'var(--aeo-text-muted)',
            dns_error: 'var(--aeo-text-muted)',
            relay_unreachable: 'var(--status-warning)',
            circuit_timeout: 'var(--status-warning)',
            circuit_destroyed: 'var(--status-error)',
            circuit_channel_closed: 'var(--status-warning)',
            circuit_connect_failed: 'var(--status-warning)',
            circuit_failed: 'var(--aeo-text-muted)'
        };
        
        // DNS Errors (from dns_* metadata fields)
        const dnsErrors = {
            dns_timeout: meta.dns_timeout || 0,
            dns_fail: meta.dns_fail || 0,
            dns_wrong_ip: meta.dns_wrong_ip || 0,
            dns_socks_error: meta.dns_socks_error || 0,
            dns_network_error: meta.dns_network_error || 0,
            dns_exception: meta.dns_exception || 0,
            dns_error: meta.dns_error || 0
        };
        const dnsErrorTotal = Object.values(dnsErrors).reduce((a, b) => a + b, 0);
        const topDnsErrors = Object.entries(dnsErrors)
            .filter(([_, count]) => count > 0)
            .sort((a, b) => b[1] - a[1])
            .slice(0, 3);
        
        // Circuit Errors (from flat circuit_* fields)
        const circuitErrors = {};
        CIRCUIT_FAILURE_TYPES.forEach(key => {
            const count = meta[key] || 0;
            if (count > 0) circuitErrors[key] = count;
        });
        const circuitErrorTotal = Object.values(circuitErrors).reduce((a, b) => a + b, 0);
        const topCircuitErrors = Object.entries(circuitErrors)
            .sort((a, b) => b[1] - a[1])
            .slice(0, 3);
        
        // Build hierarchical results display
        if (dnsErrorTotal > 0 || circuitErrorTotal > 0) {
            html += `
                <div class="details-row" style="flex-direction: column; gap: 0.75rem;">
                    <div class="detail-item">
                        <span class="detail-label" style="color: var(--aeo-green);">📊 Results:</span>
                    </div>
                    <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 1rem;">
            `;
            
            // DNS Errors section
            if (dnsErrorTotal > 0) {
                html += `
                    <div style="background: var(--aeo-dark-tertiary); padding: 0.75rem 1rem; border-radius: 8px;">
                        <div style="font-weight: 600; color: var(--status-error); margin-bottom: 0.4rem; font-size: 0.9rem;">
                            🔴 DNS Errors (${dnsErrorTotal.toLocaleString()})
                        </div>
                        <div style="display: flex; flex-direction: column; gap: 0.15rem; font-size: 0.8rem;">
                            ${topDnsErrors.map(([status, count]) => 
                                `<div style="display: flex; justify-content: space-between; gap: 1rem;"><span style="color: var(--aeo-text-muted);">${status.replace('dns_', '')}</span><span style="color: ${statusColors[status] || 'var(--aeo-text-muted)'}; font-family: monospace;">${count.toLocaleString()}</span></div>`
                            ).join('')}
                        </div>
                    </div>
                `;
            } else {
                html += `<div></div>`; // Empty placeholder for grid
            }
            
            // Circuit Errors section
            if (circuitErrorTotal > 0) {
                html += `
                    <div style="background: var(--aeo-dark-tertiary); padding: 0.75rem 1rem; border-radius: 8px;">
                        <div style="font-weight: 600; color: var(--status-warning); margin-bottom: 0.4rem; font-size: 0.9rem;">
                            🟠 Circuit Errors (${circuitErrorTotal.toLocaleString()})
                        </div>
                        <div style="display: flex; flex-direction: column; gap: 0.15rem; font-size: 0.8rem;">
                            ${topCircuitErrors.map(([status, count]) => 
                                `<div style="display: flex; justify-content: space-between; gap: 1rem;"><span style="color: var(--aeo-text-muted);">${status.replace('circuit_', '')}</span><span style="color: ${statusColors[status] || 'var(--aeo-text-muted)'}; font-family: monospace;">${count.toLocaleString()}</span></div>`
                            ).join('')}
                        </div>
                    </div>
                `;
            } else {
                html += `<div></div>`; // Empty placeholder for grid
            }
            
            html += `
                    </div>
                </div>
            `;
        }
        
        // Row 3-5: Timing (Total, Socket, DNS)
        const timing = meta.timing || {};
        
        // Helper to build timing row
        const buildTimingRow = (label, title, stats, icon) => {
            if (!stats || stats.avg_ms === undefined || stats.avg_ms === null) return '';
            const items = [
                ['Min', stats.min_ms],
                ['Avg', stats.avg_ms],
                ['P50', stats.p50_ms],
                ['P95', stats.p95_ms],
                ['P99', stats.p99_ms],
                ['Max', stats.max_ms]
            ].filter(([_, val]) => val !== undefined && val !== null);
            
            if (items.length === 0) return '';
            return `
                <div class="details-row">
                    <div class="detail-item">
                        <span class="detail-label" style="color: var(--aeo-green); cursor: help;" title="${title}">${icon} ${label}:</span>
                    </div>
                    ${items.map(([lbl, value]) => 
                        `<div class="detail-item"><span class="detail-label">${lbl}:</span> <span class="detail-value">${formatLatency(value)}</span></div>`
                    ).join('')}
                </div>
            `;
        };
        
        // Total timing (Tor circuit + DNS resolution)
        html += buildTimingRow(
            'Latency',
            'Total time including Tor circuit establishment (guard → exit) plus DNS resolution through the exit relay.',
            timing.total,
            '⏱️'
        );

        // DNS resolver shares (sampled Cloudflare DNS analytics, exit-probability weighted)
        const rs = meta.resolvers;
        if (rs && rs.public_share_pct) {
            const pct = (v) => `${(Number(v) || 0).toFixed(1)}%`;
            const providers = [['Google', 'google'], ['Cloudflare', 'cloudflare'], ['Quad9', 'quad9'], ['OpenDNS', 'opendns'], ['Freifunk München', 'ffmuc']];
            const tiers = [['Local /24', 'local_24'], ['Local /22', 'local_22'], ['Local AS', 'local_as'], ['Local operator', 'local_operator']];
            const share = rs.share_pct || {};
            const tiered = share.local_24 !== undefined;  // version 2 splits "local" into tiers
            const publicKeys = providers.map(([, key]) => key);
            const localKeys = tiered ? tiers.map(([, key]) => key) : ['local'];
            // Every lookup is in exactly one of these categories, so they are rounded together and
            // add up to 100.0%; Public and Local are the sums of their rounded parts.
            const tenths = roundSharesToTotal([...publicKeys, ...localKeys, 'other', 'unknown'], share);
            const shareOf = (keys, fallback) => tenths
                ? `${(keys.reduce((sum, key) => sum + tenths[key], 0) / 10).toFixed(1)}%`
                : pct(fallback);
            const row = (label, title, items) => `
                <div class="details-row">
                    <div class="detail-item"><span class="detail-label" style="color: var(--aeo-green); cursor: help;" title="${title}">${label}:</span></div>
                    ${items.map(([lbl, v]) => `<div class="detail-item"><span class="detail-label">${lbl}:</span> <span class="detail-value">${v}</span></div>`).join('')}
                </div>
            `;
            if (rs.share_pct) {
                const covered = Number(rs.exits_covered) || 0;
                const total = Number(rs.exits_total) || 0;
                html += row('📡 All DNS resolvers', "Estimated share of exit DNS lookups (weighted by exit probability), from sampled queries at our authoritative DNS over recent scans (3.5-day half-life). Every lookup is in exactly one of Public, Local, Other and Unknown. Other: any other resolver. Unknown: its network could not be looked up. Exits covered: exits with DNS success and enough sampled queries to count, out of all exits with DNS success.", [
                    ['Exits covered', `${pct(total ? 100 * covered / total : 0)} (${covered.toLocaleString()} / ${total.toLocaleString()})`],
                    ['Public', shareOf(publicKeys, rs.public_share_pct.all)],
                    ['Local', shareOf(localKeys, localKeys.reduce((sum, key) => sum + (Number(share[key]) || 0), 0))],
                    ['Other', shareOf(['other'], share.other)],
                    ['Unknown', shareOf(['unknown'], share.unknown)],
                ]);
            }
            html += row('🌐 Public DNS resolvers', "Estimated share of exit DNS lookups (weighted by exit probability) sent via public resolver services, from sampled queries at our authoritative DNS over recent scans (3.5-day half-life).",
                providers.map(([label, key]) => [label, shareOf([key], rs.public_share_pct[key])]));
            // Version 2: the exit's own resolvers, split by distance from the exit
            if (tiered) {
                html += row('🏠 Local DNS resolvers', "Estimated share of exit DNS lookups (weighted by exit probability) sent via the exit's own resolvers. Each lookup counts in the first tier it matches. Local /24: same IPv4 /24 or IPv6 /64 as the exit, including its own address. Local /22: same IPv4 /22 or IPv6 /48, but not the same /24 or /64. Local AS: same origin AS, outside those prefixes. Local operator: run by the same AROI-validated operator, outside the exit's prefix and AS.",
                    tiers.map(([label, key]) => [label, shareOf([key], share[key])]));
            }
        }

        // Compute failures from results (no longer stored in separate array)
        const results = data.results || [];
        allFailures = results.filter(r => r.status !== 'success');
        
        // Failed relays section with pagination
        if (allFailures.length > 0) {
            html += `
                <div class="subsection-header" style="border-top: 1px solid var(--aeo-border-solid); padding-top: 1rem; margin-top: 0;">
                    <span class="subsection-title">⚠️ Failed Relays</span>
                    <span class="subsection-count">${allFailures.length} relays</span>
                </div>
                <div id="failures-table-container"></div>
            `;
        }
        
        contentEl.innerHTML = html;
        
        // Render first page of failures table (after DOM is set)
        if (allFailures.length > 0) displayFailuresPage(0);
        
    } catch (err) {
        contentEl.innerHTML = `
            <div class="error-message">
                Unable to load results. The scan may not have run yet.<br>
                <small>${escapeHtml(err.message)}</small>
            </div>
        `;
        timestampEl.textContent = '—';
    }
}

function formatLatency(ms) {
    if (ms >= 1000) {
        return (ms / 1000).toFixed(2) + 's';
    }
    return Math.round(ms) + 'ms';
}

function escapeHtml(str) {
    if (str === null || str === undefined) return '';
    const div = document.createElement('div');
    div.textContent = String(str);
    return div.innerHTML;
}

function formatTimestamp(isoString) {
    try {
        const date = new Date(isoString);
        return date.toLocaleString('en-US', {
            year: 'numeric',
            month: 'short',
            day: 'numeric',
            hour: '2-digit',
            minute: '2-digit',
            second: '2-digit',
            timeZoneName: 'short'
        });
    } catch (e) {
        return isoString;
    }
}

// Shared: pagination controls HTML (prev/next + page info)
function paginationControls(page, totalPages, totalItems, perPage) {
    if (totalPages <= 1) return '';
    const start = page * perPage;
    return `
        <div class="pagination-controls">
            <button class="button page-btn" data-page="${page - 1}" ${page === 0 ? 'disabled' : ''}>← Prev</button>
            <span class="pagination-info">Page ${page + 1} of ${totalPages} <span class="pagination-range">(${start + 1}\u2013${Math.min(start + perPage, totalItems)} of ${totalItems})</span></span>
            <button class="button page-btn" data-page="${page + 1}" ${page === totalPages - 1 ? 'disabled' : ''}>Next →</button>
        </div>`;
}

// Shared: bind click handlers to .page-btn elements within a container
function bindPageButtons(container, callback) {
    container.querySelectorAll('.page-btn').forEach(btn => {
        btn.addEventListener('click', function() {
            if (!this.disabled) callback(parseInt(this.dataset.page, 10));
        });
    });
}

// Text for a wrong_ip row: every observed wrong address and the probe that
// saw it. Uses the row's expected address. Falls back to the stored error
// when that address was not recorded.
function wrongIpFailureText(f) {
    const cv = f.cv || {};
    const per = cv.per_instance || {};
    let expected = f.expected_ip || '';
    const observed = [];
    Object.keys(per).forEach((name) => {
        const inst = per[name] || {};
        if (!expected && inst.expected_ip) expected = inst.expected_ip;
        if (inst.status !== 'wrong_ip') return;
        const ip = inst.resolved_ip ? String(inst.resolved_ip) : '';
        observed.push(ip ? `${ip} (${name})` : name);
    });
    if (observed.length === 0 && f.resolved_ip) observed.push(String(f.resolved_ip));
    if (!expected) return f.error || (observed.length ? `Wrong address ${observed.join(', ')}` : '');
    let text = `Expected ${expected}; got ${observed.length ? observed.join(', ') : 'unknown'}`;
    const succeeded = Number(cv.instances_success) || 0;
    const total = Number(cv.instances_total) || 0;
    if (succeeded > 0 && total > 0) {
        text += `; ${succeeded}/${total} probes succeeded`;
    }
    return text;
}

function failureErrorText(f) {
    if (f.status === 'wrong_ip') return wrongIpFailureText(f);
    return f.error || '';
}

// Display a page of the failures table
function displayFailuresPage(page) {
    const container = document.getElementById('failures-table-container');
    if (!container || allFailures.length === 0) return;

    const totalPages = Math.ceil(allFailures.length / failuresPerPage);
    page = Math.max(0, Math.min(page | 0, totalPages - 1));
    const start = page * failuresPerPage;

    container.innerHTML = `
        <table class="failures-table">
            <thead><tr><th>Nickname</th><th>Fingerprint</th><th>Status</th><th>Error</th></tr></thead>
            <tbody>${allFailures.slice(start, start + failuresPerPage).map(f => {
                const err = failureErrorText(f);
                const shown = f.status === 'wrong_ip' || err.length <= 120
                    ? err
                    : err.slice(0, 120) + '...';
                const title = escapeHtml(err).replace(/"/g, '&quot;');
                return `<tr>
                    <td><strong>${escapeHtml(f.exit_nickname || 'Unknown')}</strong></td>
                    <td class="fingerprint"><a href="${getTorMetricsUrl(f.exit_fingerprint)}" target="_blank" rel="noopener">${f.exit_fingerprint || ''}</a></td>
                    <td><span class="status-badge ${f.status || 'error'}">${f.status || 'error'}</span></td>
                    <td style="color: var(--aeo-text-muted); font-size: 0.8rem;" title="${title}">${escapeHtml(shown)}</td>
                </tr>`;
            }).join('')}</tbody>
        </table>
        ${paginationControls(page, totalPages, allFailures.length, failuresPerPage)}`;

    bindPageButtons(container, p => {
        displayFailuresPage(p);
        container.previousElementSibling?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
}

// Pagination state for file list
let currentPage = 0;
const filesPerPage = 10;
let allFiles = [];

// Security: Validate filename format
const VALID_FILE = /^dns_health_(\d{4})-(\d{2})-(\d{2})_(\d{2})-(\d{2})-(\d{2})\.json$/;
const VALID_ARCHIVE = /^archives\/exitmap-\d{6}\.tar\.gz$/;

// Load and display all JSON files with pagination
async function loadFileList() {
    const fileList = document.getElementById('file-list');
    
    try {
        const response = await fetch('/files.json');
        allFiles = await response.json();
        
        if (!allFiles || allFiles.length === 0) {
            fileList.innerHTML = `
                <li class="file-item">
                    <div>
                        <div class="file-name">📂 Historical Results</div>
                        <div class="file-meta">Results will appear here after scan runs</div>
                    </div>
                </li>
            `;
            return;
        }
        
        displayPage(0);
    } catch (error) {
        console.error('Error loading file list:', error);
        fileList.innerHTML = `
            <li class="file-item">
                <div>
                    <div class="file-name">📂 Historical Results</div>
                    <div class="file-meta">Check back after scan runs</div>
                </div>
            </li>
        `;
    }
}

// Display a specific page of results
function displayPage(page) {
    const fileList = document.getElementById('file-list');
    const totalPages = Math.ceil(allFiles.length / filesPerPage);
    page = Math.max(0, Math.min(page | 0, totalPages - 1));
    currentPage = page;
    
    const pageFiles = allFiles.slice(page * filesPerPage, (page + 1) * filesPerPage);
    
    const html = pageFiles.map(filename => {
        const match = VALID_FILE.exec(filename);
        if (!match && !VALID_ARCHIVE.test(filename)) {
            console.warn('Invalid filename rejected:', filename);
            return '';
        }
        
        let displayDate = escapeHtml(filename);
        if (match) {
            const [, y, mo, d, h, mi, s] = match;
            const dateObj = new Date(`${y}-${mo}-${d}T${h}:${mi}:${s}`);
            const timePart = dateObj.toLocaleTimeString('en-US', {
                hour: 'numeric', minute: '2-digit', second: '2-digit', timeZoneName: 'short'
            });
            displayDate = escapeHtml(`${y}-${mo}-${d} ${timePart}`);
        }
        
        const safeFilename = encodeURIComponent(filename);
        return `
            <li class="file-item">
                <div>
                    <div class="file-name">${displayDate}</div>
                    <div class="file-meta">${escapeHtml(filename)}</div>
                </div>
                <div style="display: flex; gap: 0.5rem;">
                    <a href="/${safeFilename}" class="button" target="_blank" rel="noopener noreferrer">👁️ View</a>
                    <a href="/${safeFilename}" class="button" download>⬇️ Download</a>
                </div>
            </li>`;
    }).join('');
    
    // Pagination controls (reuses shared helpers)
    const pagination = totalPages > 1 ? `
        <li class="file-item" style="margin-top: 1rem; border-color: var(--aeo-green); justify-content: center;">
            ${paginationControls(page, totalPages, allFiles.length, filesPerPage)}
        </li>` : '';
    
    fileList.innerHTML = html + pagination;
    bindPageButtons(fileList, displayPage);
}

// Initialize when DOM is ready
document.addEventListener('DOMContentLoaded', function() {
    loadStats();
    loadFileList();
    
    // Refresh stats every 5 minutes
    setInterval(loadStats, 5 * 60 * 1000);
});
