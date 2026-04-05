import type { ScanReport, Severity } from '../types.js';
import { isScanReportV2 } from '../types.js';

const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

const SEVERITY_COLORS: Record<Severity, string> = {
  critical: '#ef4444',
  high: '#f97316',
  medium: '#eab308',
  low: '#3b82f6',
  info: '#6b7280',
};

const SEVERITY_BG: Record<Severity, string> = {
  critical: 'rgba(239,68,68,0.15)',
  high: 'rgba(249,115,22,0.15)',
  medium: 'rgba(234,179,8,0.15)',
  low: 'rgba(59,130,246,0.15)',
  info: 'rgba(107,114,128,0.15)',
};

const GRADE_COLORS: Record<string, string> = {
  A: '#22c55e',
  B: '#84cc16',
  C: '#eab308',
  D: '#f97316',
  F: '#ef4444',
};

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function generateCSS(): string {
  return `
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

    :root {
      --bg: #0f172a;
      --surface: #1e293b;
      --surface2: #273549;
      --border: #334155;
      --text: #f1f5f9;
      --text-muted: #94a3b8;
      --text-dim: #64748b;
      --critical: #ef4444;
      --high: #f97316;
      --medium: #eab308;
      --low: #3b82f6;
      --info: #6b7280;
      --green: #22c55e;
      --radius: 12px;
      --radius-sm: 8px;
    }

    body {
      background: var(--bg);
      color: var(--text);
      font-family: system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
      font-size: 15px;
      line-height: 1.6;
      min-height: 100vh;
    }

    a { color: var(--low); text-decoration: none; }
    a:hover { text-decoration: underline; }

    .container {
      max-width: 1100px;
      margin: 0 auto;
      padding: 0 24px 60px;
    }

    /* ── Header ── */
    .header {
      background: linear-gradient(135deg, #1a237e 0%, #0d47a1 40%, #0f172a 100%);
      border-bottom: 1px solid var(--border);
      padding: 48px 24px 40px;
      text-align: center;
      position: relative;
      overflow: hidden;
    }
    .header::before {
      content: '';
      position: absolute;
      inset: 0;
      background: radial-gradient(ellipse at 50% 0%, rgba(59,130,246,0.25) 0%, transparent 70%);
    }
    .header-inner { position: relative; z-index: 1; max-width: 1100px; margin: 0 auto; }
    .header-logo {
      font-size: 13px;
      font-weight: 600;
      letter-spacing: 2px;
      text-transform: uppercase;
      color: #93c5fd;
      margin-bottom: 8px;
    }
    .header-title {
      font-size: 36px;
      font-weight: 800;
      color: #fff;
      margin-bottom: 8px;
      letter-spacing: -0.5px;
    }
    .header-subtitle {
      color: #93c5fd;
      font-size: 15px;
    }

    /* ── Cards grid ── */
    .cards {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: 16px;
      margin: 32px 0;
    }

    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 24px;
      box-shadow: 0 4px 24px rgba(0,0,0,0.3);
      transition: transform 0.15s ease, box-shadow 0.15s ease;
    }
    .card:hover {
      transform: translateY(-2px);
      box-shadow: 0 8px 32px rgba(0,0,0,0.4);
    }
    .card-label {
      font-size: 11px;
      font-weight: 600;
      letter-spacing: 1.5px;
      text-transform: uppercase;
      color: var(--text-dim);
      margin-bottom: 10px;
    }
    .card-value {
      font-size: 42px;
      font-weight: 800;
      line-height: 1;
    }
    .card-sub {
      font-size: 13px;
      color: var(--text-muted);
      margin-top: 6px;
    }

    /* ── Risk gauge card ── */
    .gauge-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 28px 24px;
      box-shadow: 0 4px 24px rgba(0,0,0,0.3);
      display: flex;
      align-items: center;
      gap: 28px;
      grid-column: span 2;
    }
    .gauge-svg { flex-shrink: 0; }
    .gauge-info { flex: 1; }
    .gauge-grade {
      font-size: 56px;
      font-weight: 900;
      line-height: 1;
      letter-spacing: -2px;
    }
    .gauge-score {
      font-size: 18px;
      color: var(--text-muted);
      margin-top: 4px;
      font-weight: 600;
    }
    .gauge-tagline {
      font-size: 14px;
      color: var(--text-dim);
      margin-top: 8px;
    }

    /* ── Breakdown bar ── */
    .breakdown {
      margin-top: 20px;
    }
    .breakdown-row {
      display: flex;
      align-items: center;
      gap: 10px;
      margin-bottom: 8px;
    }
    .breakdown-label {
      font-size: 12px;
      color: var(--text-muted);
      width: 120px;
      flex-shrink: 0;
    }
    .breakdown-bar-wrap {
      flex: 1;
      background: var(--surface2);
      border-radius: 4px;
      height: 8px;
      overflow: hidden;
    }
    .breakdown-bar-fill {
      height: 100%;
      border-radius: 4px;
      transition: width 0.6s ease;
    }
    .breakdown-score {
      font-size: 12px;
      font-weight: 600;
      color: var(--text);
      width: 30px;
      text-align: right;
    }

    /* ── Section heading ── */
    .section-title {
      font-size: 13px;
      font-weight: 700;
      letter-spacing: 1.5px;
      text-transform: uppercase;
      color: var(--text-dim);
      margin: 40px 0 16px;
      display: flex;
      align-items: center;
      gap: 10px;
    }
    .section-title::after {
      content: '';
      flex: 1;
      height: 1px;
      background: var(--border);
    }

    /* ── Filter buttons ── */
    .filter-row {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 16px;
    }
    .filter-btn {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 5px 14px;
      border-radius: 20px;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text-muted);
      font-size: 13px;
      font-weight: 500;
      cursor: pointer;
      transition: all 0.15s ease;
      user-select: none;
    }
    .filter-btn:hover { border-color: #475569; color: var(--text); }
    .filter-btn.active {
      color: #fff;
      border-color: transparent;
    }
    .filter-btn .dot {
      width: 8px; height: 8px;
      border-radius: 50%;
    }

    /* ── Findings list ── */
    .findings-list { display: flex; flex-direction: column; gap: 8px; }

    .finding-item {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      overflow: hidden;
      transition: border-color 0.15s ease;
    }
    .finding-item:hover { border-color: #475569; }
    .finding-item.hidden { display: none; }

    .finding-header {
      display: flex;
      align-items: center;
      gap: 12px;
      padding: 14px 18px;
      cursor: pointer;
      user-select: none;
    }
    .finding-severity-badge {
      padding: 2px 10px;
      border-radius: 12px;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.5px;
      text-transform: uppercase;
      flex-shrink: 0;
    }
    .finding-type {
      font-weight: 600;
      font-size: 14px;
      flex: 1;
    }
    .finding-source {
      font-size: 12px;
      color: var(--text-dim);
      font-family: 'SF Mono', 'Fira Code', monospace;
    }
    .finding-chevron {
      color: var(--text-dim);
      font-size: 12px;
      transition: transform 0.2s ease;
      flex-shrink: 0;
    }
    .finding-item.open .finding-chevron { transform: rotate(90deg); }

    .finding-body {
      display: none;
      padding: 0 18px 16px;
      border-top: 1px solid var(--border);
    }
    .finding-item.open .finding-body { display: block; }

    .finding-detail-grid {
      display: grid;
      grid-template-columns: 140px 1fr;
      gap: 6px 12px;
      margin-top: 12px;
    }
    .detail-key {
      font-size: 12px;
      color: var(--text-dim);
      font-weight: 500;
      padding-top: 2px;
    }
    .detail-val {
      font-size: 13px;
      color: var(--text);
      font-family: 'SF Mono', 'Fira Code', monospace;
      word-break: break-all;
    }
    .detail-context {
      font-size: 13px;
      color: var(--text-muted);
      font-family: 'SF Mono', 'Fira Code', monospace;
      word-break: break-all;
      background: var(--surface2);
      border-radius: 6px;
      padding: 8px 12px;
    }
    .detail-rec {
      font-size: 13px;
      color: #86efac;
    }
    .confidence-bar {
      display: inline-flex;
      align-items: center;
      gap: 8px;
    }
    .conf-track {
      width: 80px;
      height: 6px;
      background: var(--surface2);
      border-radius: 3px;
      overflow: hidden;
    }
    .conf-fill {
      height: 100%;
      border-radius: 3px;
      background: linear-gradient(90deg, #22c55e, #eab308, #ef4444);
      background-size: 300% 100%;
    }

    /* ── Source breakdown table ── */
    .source-table {
      width: 100%;
      border-collapse: collapse;
    }
    .source-table th {
      text-align: left;
      padding: 10px 14px;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 1px;
      text-transform: uppercase;
      color: var(--text-dim);
      border-bottom: 1px solid var(--border);
    }
    .source-table td {
      padding: 10px 14px;
      font-size: 13px;
      border-bottom: 1px solid rgba(51,65,85,0.5);
    }
    .source-table tr:last-child td { border-bottom: none; }
    .source-table tr:hover td { background: var(--surface2); }
    .source-badge {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 4px;
      font-size: 11px;
      font-weight: 600;
      background: var(--surface2);
      color: var(--text-muted);
      font-family: monospace;
    }
    .findings-count-cell {
      font-weight: 700;
    }

    /* ── Share section ── */
    .share-card {
      background: linear-gradient(135deg, #0f2044 0%, #1e293b 100%);
      border: 1px solid #1d4ed8;
      border-radius: var(--radius);
      padding: 28px;
      margin-top: 8px;
    }
    .share-title {
      font-size: 15px;
      font-weight: 700;
      color: #93c5fd;
      margin-bottom: 12px;
    }
    .share-text {
      background: var(--surface2);
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      padding: 16px;
      font-size: 14px;
      color: var(--text);
      line-height: 1.7;
      white-space: pre-wrap;
      margin-bottom: 12px;
    }
    .copy-btn {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 8px 18px;
      background: #1d4ed8;
      color: #fff;
      border: none;
      border-radius: 8px;
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
      transition: background 0.15s ease;
    }
    .copy-btn:hover { background: #2563eb; }

    /* ── Footer ── */
    .footer {
      text-align: center;
      padding: 32px 24px;
      border-top: 1px solid var(--border);
      color: var(--text-dim);
      font-size: 13px;
      margin-top: 48px;
    }
    .footer strong { color: var(--text-muted); }

    /* ── Empty state ── */
    .empty-state {
      text-align: center;
      padding: 60px 24px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
    }
    .empty-state .big-check { font-size: 56px; }
    .empty-state h3 { font-size: 22px; margin: 16px 0 8px; color: var(--green); }
    .empty-state p { color: var(--text-muted); }

    /* ── Responsive ── */
    @media (max-width: 640px) {
      .header-title { font-size: 26px; }
      .gauge-card { flex-direction: column; grid-column: span 1; }
      .cards { grid-template-columns: 1fr 1fr; }
      .finding-source { display: none; }
    }

    /* ── Print ── */
    @media print {
      body { background: #fff; color: #000; }
      .card, .gauge-card, .finding-item, .share-card {
        background: #f8f8f8; border-color: #ddd;
        box-shadow: none;
      }
      .card:hover, .finding-item:hover { transform: none; }
      .copy-btn { display: none; }
      .filter-row { display: none; }
      .finding-body { display: block !important; }
    }
  `;
}

function generateGaugeSvg(score: number, grade: string): string {
  const gradeColor = GRADE_COLORS[grade] ?? '#6b7280';
  const radius = 52;
  const cx = 70;
  const cy = 70;
  const circumference = 2 * Math.PI * radius;
  // Map 0-10 to 0-circumference (leaving ~25% gap at bottom for aesthetics)
  const arcFraction = 0.75;
  const totalArc = circumference * arcFraction;
  const fillArc = (score / 10) * totalArc;
  const rotation = 135; // start at bottom-left

  return `<svg class="gauge-svg" width="140" height="140" viewBox="0 0 140 140" aria-hidden="true">
    <defs>
      <linearGradient id="gaugeGrad" x1="0%" y1="0%" x2="100%" y2="0%">
        <stop offset="0%" style="stop-color:#22c55e"/>
        <stop offset="50%" style="stop-color:#eab308"/>
        <stop offset="100%" style="stop-color:#ef4444"/>
      </linearGradient>
    </defs>
    <!-- Track -->
    <circle cx="${cx}" cy="${cy}" r="${radius}"
      fill="none"
      stroke="#334155"
      stroke-width="10"
      stroke-dasharray="${totalArc} ${circumference - totalArc}"
      stroke-linecap="round"
      transform="rotate(${rotation} ${cx} ${cy})"
    />
    <!-- Fill -->
    <circle cx="${cx}" cy="${cy}" r="${radius}"
      fill="none"
      stroke="url(#gaugeGrad)"
      stroke-width="10"
      stroke-dasharray="${fillArc} ${circumference - fillArc}"
      stroke-linecap="round"
      transform="rotate(${rotation} ${cx} ${cy})"
      style="transition: stroke-dasharray 1s ease"
    />
    <!-- Score text -->
    <text x="${cx}" y="${cy - 4}" text-anchor="middle"
      font-family="system-ui,-apple-system,sans-serif"
      font-size="26" font-weight="800" fill="${gradeColor}"
    >${score.toFixed(1)}</text>
    <text x="${cx}" y="${cy + 16}" text-anchor="middle"
      font-family="system-ui,-apple-system,sans-serif"
      font-size="11" font-weight="500" fill="#64748b"
    >/ 10</text>
  </svg>`;
}

function generateHeader(report: ScanReport): string {
  const date = new Date(report.timestamp).toLocaleDateString('en-US', {
    year: 'numeric',
    month: 'long',
    day: 'numeric',
  });
  return `<header class="header">
  <div class="header-inner">
    <div class="header-logo">agent-memory-guard v${escapeHtml(report.version)}</div>
    <h1 class="header-title">Security Scan Report</h1>
    <div class="header-subtitle">Scanned ${report.sourcesScanned} source${report.sourcesScanned !== 1 ? 's' : ''} &nbsp;·&nbsp; ${date} &nbsp;·&nbsp; ${report.scanDurationMs}ms</div>
  </div>
</header>`;
}

function generateSummaryCards(report: ScanReport): string {
  const { riskScore, findings } = report;
  const gradeColor = GRADE_COLORS[riskScore.grade] ?? '#6b7280';

  const countsBySeverity = SEVERITY_ORDER.map(sev => ({
    sev,
    count: findings.filter(f => f.severity === sev).length,
  }));

  // Score cards for each severity
  const severityCards = countsBySeverity
    .filter(({ count }) => count > 0)
    .map(({ sev, count }) => {
      const color = SEVERITY_COLORS[sev];
      const bg = SEVERITY_BG[sev];
      return `<div class="card" style="border-color:${color}30; background: ${bg}">
        <div class="card-label">${sev}</div>
        <div class="card-value" style="color:${color}">${count}</div>
        <div class="card-sub">finding${count !== 1 ? 's' : ''}</div>
      </div>`;
    })
    .join('\n');

  const allZero = findings.length === 0;
  const severitySection = allZero
    ? `<div class="card" style="border-color:#22c55e40; background: rgba(34,197,94,0.1)">
        <div class="card-label">Status</div>
        <div class="card-value" style="color:#22c55e">Clean</div>
        <div class="card-sub">no findings</div>
      </div>`
    : severityCards;

  // Breakdown bars
  const breakdownRows = [
    { label: 'PII Exposure', value: riskScore.breakdown.piiExposure, color: '#ef4444' },
    { label: 'Secret Leakage', value: riskScore.breakdown.secretLeakage, color: '#f97316' },
    { label: 'Config Security', value: riskScore.breakdown.configSecurity, color: '#eab308' },
    { label: 'Data Retention', value: riskScore.breakdown.dataRetention, color: '#3b82f6' },
  ]
    .map(
      row => `<div class="breakdown-row">
        <div class="breakdown-label">${row.label}</div>
        <div class="breakdown-bar-wrap">
          <div class="breakdown-bar-fill" style="width:${(row.value / 10) * 100}%; background:${row.color}"></div>
        </div>
        <div class="breakdown-score">${row.value.toFixed(1)}</div>
      </div>`,
    )
    .join('\n');

  return `<div class="container">
  <div class="cards">
    <div class="gauge-card">
      ${generateGaugeSvg(riskScore.overall, riskScore.grade)}
      <div class="gauge-info">
        <div class="gauge-grade" style="color:${gradeColor}">Grade ${escapeHtml(riskScore.grade)}</div>
        <div class="gauge-score">Risk Score: ${riskScore.overall.toFixed(1)} / 10</div>
        <div class="gauge-tagline">${escapeHtml(riskScore.tagline)}</div>
        <div class="breakdown">${breakdownRows}</div>
      </div>
    </div>
    ${severitySection}
    <div class="card">
      <div class="card-label">Sources</div>
      <div class="card-value" style="color:#3b82f6">${report.sourcesScanned}</div>
      <div class="card-sub">scanned</div>
    </div>
    <div class="card">
      <div class="card-label">Total Issues</div>
      <div class="card-value" style="color:${findings.length > 0 ? '#f97316' : '#22c55e'}">${findings.length}</div>
      <div class="card-sub">finding${findings.length !== 1 ? 's' : ''}</div>
    </div>
  </div>`;
}

function generateFindings(report: ScanReport, options: { showRaw?: boolean }): string {
  const { findings } = report;
  const { showRaw = false } = options;

  if (findings.length === 0) {
    return `
  <div class="section-title">Findings</div>
  <div class="empty-state">
    <div class="big-check">✅</div>
    <h3>No Sensitive Data Found</h3>
    <p>Your agent memory looks clean. No PII, secrets, or sensitive data detected.</p>
  </div>`;
  }

  const filterButtons = SEVERITY_ORDER.filter(sev => findings.some(f => f.severity === sev))
    .map(sev => {
      const count = findings.filter(f => f.severity === sev).length;
      const color = SEVERITY_COLORS[sev];
      return `<button class="filter-btn active" data-sev="${sev}" style="background:${color}20; border-color:${color}40; color:${color}"
          onclick="toggleFilter('${sev}', this)">
          <span class="dot" style="background:${color}"></span>
          ${sev} (${count})
        </button>`;
    })
    .join('\n');

  const findingItems = findings
    .map((f, idx) => {
      const color = SEVERITY_COLORS[f.severity];
      const bg = SEVERITY_BG[f.severity];
      const value = showRaw ? escapeHtml(f.rawValue) : escapeHtml(f.redactedValue);
      const confPct = Math.round(f.confidence * 100);
      // Show last 2-3 path segments
      const pathParts = f.source.replace(/\\/g, '/').split('/');
      const shortPath = pathParts.length > 2 ? pathParts.slice(-2).join('/') : pathParts.join('/');

      return `<div class="finding-item" data-sev="${f.severity}" id="finding-${idx}">
          <div class="finding-header" onclick="toggleFinding(${idx})">
            <span class="finding-severity-badge" style="background:${bg}; color:${color}">${f.severity.toUpperCase()}</span>
            <span class="finding-type">${escapeHtml(f.type.replace(/_/g, ' '))}</span>
            <span class="finding-source">${escapeHtml(shortPath)}:${f.line}</span>
            <span class="finding-chevron">▶</span>
          </div>
          <div class="finding-body">
            <div class="finding-detail-grid">
              <div class="detail-key">Value</div>
              <div class="detail-val">${value}</div>
              <div class="detail-key">Context</div>
              <div class="detail-context">${escapeHtml(f.context)}</div>
              <div class="detail-key">Source</div>
              <div class="detail-val">${escapeHtml(f.source)}:${f.line}</div>
              <div class="detail-key">Detector</div>
              <div class="detail-val">${escapeHtml(f.detector)}</div>
              <div class="detail-key">Confidence</div>
              <div class="detail-val">
                <span class="confidence-bar">
                  <span class="conf-track">
                    <span class="conf-fill" style="width:${confPct}%; background-position: ${confPct}% 0"></span>
                  </span>
                  ${confPct}%
                </span>
              </div>
              <div class="detail-key">Recommendation</div>
              <div class="detail-rec">${escapeHtml(f.recommendation)}</div>
            </div>
          </div>
        </div>`;
    })
    .join('\n');

  return `
  <div class="section-title">Findings (${findings.length})</div>
  <div class="filter-row">
    <button class="filter-btn active" data-sev="all"
        style="background:#334155; border-color:#475569; color:#f1f5f9"
        onclick="filterAll(this)">
      All (${findings.length})
    </button>
    ${filterButtons}
  </div>
  <div class="findings-list">
    ${findingItems}
  </div>`;
}

function generateSourceBreakdown(report: ScanReport): string {
  if (report.sources.length === 0) return '';

  const rows = report.sources
    .map(s => {
      const hasFindings = s.findingsCount > 0;
      const countCell = hasFindings
        ? `<td class="findings-count-cell" style="color:#f97316">${s.findingsCount}</td>`
        : `<td class="findings-count-cell" style="color:#22c55e">0</td>`;
      return `<tr>
          <td>${escapeHtml(s.name)}</td>
          <td><span class="source-badge">${escapeHtml(s.type)}</span></td>
          <td style="color:#64748b; font-family:monospace; font-size:12px">${escapeHtml(s.path)}</td>
          ${countCell}
        </tr>`;
    })
    .join('\n');

  const errorRows =
    report.errors.length > 0
      ? report.errors
          .map(
            e =>
              `<tr>
          <td>${escapeHtml(e.source)}</td>
          <td><span class="source-badge" style="background:rgba(239,68,68,0.15); color:#ef4444">error</span></td>
          <td style="color:#64748b; font-family:monospace; font-size:12px">${escapeHtml(e.path)}</td>
          <td style="color:#ef4444">—</td>
        </tr>`,
          )
          .join('\n')
      : '';

  return `
  <div class="section-title">Source Breakdown</div>
  <div class="card" style="padding: 0; overflow: hidden">
    <table class="source-table">
      <thead>
        <tr>
          <th>Name</th>
          <th>Type</th>
          <th>Path</th>
          <th>Findings</th>
        </tr>
      </thead>
      <tbody>
        ${rows}
        ${errorRows}
      </tbody>
    </table>
  </div>`;
}

function buildShareText(report: ScanReport): string {
  const { riskScore, findings } = report;
  const counts = SEVERITY_ORDER.map(sev => ({
    sev,
    count: findings.filter(f => f.severity === sev).length,
  })).filter(x => x.count > 0);
  const countStr = counts.map(c => `${c.count} ${c.sev}`).join(', ');
  const clean = findings.length === 0;

  if (clean) {
    return `Just ran agent-memory-guard on my AI agent's memory and got a clean bill of health! ✅

🔍 Risk Score: ${riskScore.overall}/10 (Grade ${riskScore.grade})
✅ No PII, secrets, or sensitive data detected

Protect your AI agent's memory: https://github.com/agent-memory-guard/agent-memory-guard

#AIAgent #Security #Privacy`;
  }

  return `Scanned my AI agent's memory with agent-memory-guard 🔍

📊 Risk Score: ${riskScore.overall}/10 (Grade ${riskScore.grade})
${countStr ? `⚠️  Found: ${countStr}` : ''}
💡 ${riskScore.tagline}

Check your own agent memory: https://github.com/agent-memory-guard/agent-memory-guard

#AIAgent #Security #Privacy #PII`;
}

function generateShareSection(report: ScanReport): string {
  const shareText = escapeHtml(buildShareText(report));
  return `
  <div class="section-title">Share</div>
  <div class="share-card">
    <div class="share-title">Share your results</div>
    <pre class="share-text" id="shareText">${shareText}</pre>
    <button class="copy-btn" onclick="copyShareText()">
      📋 Copy to clipboard
    </button>
  </div>`;
}

function generateFooter(report: ScanReport): string {
  const ts = new Date(report.timestamp).toLocaleString('en-US', {
    dateStyle: 'full',
    timeStyle: 'short',
  });
  return `</div>
<footer class="footer">
  <p>Generated by <strong>agent-memory-guard</strong> &nbsp;·&nbsp; ${escapeHtml(ts)}</p>
  <p style="margin-top:4px">One command, zero config. <a href="https://github.com/agent-memory-guard/agent-memory-guard" target="_blank">View on GitHub</a></p>
</footer>`;
}

function generateJS(): string {
  return `
    function toggleFinding(idx) {
      const el = document.getElementById('finding-' + idx);
      if (el) el.classList.toggle('open');
    }

    function toggleFilter(sev, btn) {
      const isActive = btn.classList.contains('active');
      btn.classList.toggle('active', !isActive);
      // Recompute visibility
      refreshVisibility();
    }

    function filterAll(btn) {
      // Toggle all active
      const filterBtns = document.querySelectorAll('.filter-btn[data-sev]');
      const allActive = btn.classList.contains('active');
      filterBtns.forEach(b => {
        if (b.dataset.sev !== 'all') {
          b.classList.toggle('active', !allActive);
        }
      });
      btn.classList.toggle('active', !allActive);
      refreshVisibility();
    }

    function refreshVisibility() {
      const activeSevs = new Set(
        Array.from(document.querySelectorAll('.filter-btn[data-sev].active'))
          .map(b => b.dataset.sev)
          .filter(s => s !== 'all')
      );
      document.querySelectorAll('.finding-item[data-sev]').forEach(item => {
        const sev = item.dataset.sev;
        item.classList.toggle('hidden', !activeSevs.has(sev));
      });
    }

    function copyShareText() {
      const text = document.getElementById('shareText');
      if (!text) return;
      navigator.clipboard.writeText(text.innerText).then(() => {
        const btn = document.querySelector('.copy-btn');
        if (btn) {
          btn.textContent = '✅ Copied!';
          setTimeout(() => { btn.textContent = '📋 Copy to clipboard'; }, 2000);
        }
      });
    }

    // Animate gauge on load
    document.addEventListener('DOMContentLoaded', () => {
      // Trigger reflow for the gauge transition
      const fill = document.querySelector('circle[stroke="url(#gaugeGrad)"]');
      if (fill) {
        const dasharray = fill.getAttribute('stroke-dasharray');
        fill.setAttribute('stroke-dasharray', '0 ${2 * Math.PI * 52}');
        requestAnimationFrame(() => {
          requestAnimationFrame(() => {
            if (dasharray) fill.setAttribute('stroke-dasharray', dasharray);
          });
        });
      }
    });
  `;
}

function generateVectorDashboard(report: ScanReport): string {
  if (!isScanReportV2(report) || !report.vectorStoreProfiles || report.vectorStoreProfiles.length === 0) return '';

  const riskColors: Record<string, string> = {
    critical: 'var(--critical)',
    high: 'var(--high)',
    medium: 'var(--medium)',
    low: 'var(--low)',
  };

  const cards = report.vectorStoreProfiles.map(profile => {
    const storeLabel = profile.store.collections.map(c => escapeHtml(c.name)).join(', ') || 'unknown';
    const color = riskColors[profile.overallRisk] ?? '#718096';
    return `
      <div class="card" style="border-left: 4px solid ${color};">
        <h4>${storeLabel}</h4>
        <p><strong>Risk:</strong> <span style="color: ${color}; text-transform: uppercase;">${escapeHtml(profile.overallRisk)}</span></p>
        <p>${escapeHtml(String(profile.store.totalVectors))} vectors, ${escapeHtml(String(profile.store.dimensions))}d</p>
        ${profile.recommendations.length > 0 ? `<p class="dim">${escapeHtml(profile.recommendations[0]!)}</p>` : ''}
      </div>`;
  }).join('\n');

  let anomalySection = '';
  if (report.vectorAnomalies && report.vectorAnomalies.length > 0) {
    anomalySection = `<p>${report.vectorAnomalies.length} anomaly(ies) detected across stores.</p>`;
  }

  let probeSection = '';
  if (report.probeResults && report.probeResults.length > 0) {
    const triggered = report.probeResults.filter(p => p.riskDetected);
    probeSection = `
    <div style="margin-top: 1rem;">
      <strong>Active Probes:</strong> ${triggered.length}/${report.probeResults.length} triggered
      <table style="width: 100%; margin-top: 0.5rem; border-collapse: collapse;">
        <tr><th style="text-align:left;padding:4px;border-bottom:1px solid #ddd">Category</th><th style="text-align:left;padding:4px;border-bottom:1px solid #ddd">Severity</th><th style="text-align:left;padding:4px;border-bottom:1px solid #ddd">Description</th></tr>
        ${triggered.map(p => `<tr><td style="padding:4px">${escapeHtml(p.probe.category)}</td><td style="padding:4px">${escapeHtml(p.severity)}</td><td style="padding:4px">${escapeHtml(p.description.slice(0, 120))}</td></tr>`).join('\n')}
      </table>
    </div>`;
  }

  return `
  <section>
    <h3>Vector Security Dashboard</h3>
    <div style="display: flex; flex-wrap: wrap; gap: 1rem;">
      ${cards}
    </div>
    ${anomalySection}
    ${probeSection}
  </section>`;
}

export function renderHtmlReport(
  report: ScanReport,
  options: { showRaw?: boolean } = {},
): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Agent Memory Guard Report — ${escapeHtml(new Date(report.timestamp).toLocaleDateString())}</title>
  <style>
${generateCSS()}
  </style>
</head>
<body>
${generateHeader(report)}
${generateSummaryCards(report)}
${generateFindings(report, options)}
${generateSourceBreakdown(report)}
${generateVectorDashboard(report)}
${generateShareSection(report)}
${generateFooter(report)}
  <script>
${generateJS()}
  </script>
</body>
</html>`;
}
