
import React, { useMemo, useState } from 'react'
import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import './DashboardView.css'

const parseUTC = (dateString) => {
  if (!dateString) return null
  const rawStr = String(dateString).trim().replace(' ', 'T')
  const hasOffset = /Z$/i.test(rawStr) || /[+-]\d{2}:?\d{2}$/.test(rawStr)
  const dt = new Date(hasOffset ? rawStr : `${rawStr}Z`)
  return isNaN(dt.getTime()) ? new Date(dateString) : dt
}

const formatCompact = (value) => {
  const num = Number(value) || 0
  if (num >= 1_000_000) return `${(num / 1_000_000).toFixed(1)}M`
  if (num >= 10_000) return `${(num / 1_000).toFixed(1)}K`
  if (num >= 1_000) return `${(num / 1_000).toFixed(2)}K`
  return num.toLocaleString('en-US')
}

const formatExact = (value) => (Number(value) || 0).toLocaleString('en-US')

const getRiskTheme = (score, levelLabel) => {
  const s = Number(score) || 0
  const l = String(levelLabel || '').toLowerCase()
  if (l === 'critical' || s >= 75) {
    return {
      label: 'CRITICAL',
      badge: 'Critical',
      color: '#ef4444',
      start: '#f97316',
      end: '#ef4444',
      bg: 'rgba(239, 68, 68, 0.14)',
      border: 'rgba(239, 68, 68, 0.42)',
      glow: 'rgba(239, 68, 68, 0.45)',
    }
  }
  if (l === 'high' || s >= 50) {
    return {
      label: 'HIGH',
      badge: 'High',
      color: '#f59e0b',
      start: '#fbbf24',
      end: '#f97316',
      bg: 'rgba(245, 158, 11, 0.14)',
      border: 'rgba(245, 158, 11, 0.42)',
      glow: 'rgba(245, 158, 11, 0.4)',
    }
  }
  if (l === 'medium' || s >= 25) {
    return {
      label: 'MEDIUM',
      badge: 'Medium',
      color: '#38bdf8',
      start: '#38bdf8',
      end: '#3b82f6',
      bg: 'rgba(56, 189, 248, 0.14)',
      border: 'rgba(56, 189, 248, 0.38)',
      glow: 'rgba(56, 189, 248, 0.38)',
    }
  }
  return {
    label: 'LOW',
    badge: 'Low',
    color: '#10b981',
    start: '#34d399',
    end: '#10b981',
    bg: 'rgba(16, 185, 129, 0.14)',
    border: 'rgba(16, 185, 129, 0.38)',
    glow: 'rgba(16, 185, 129, 0.35)',
  }
}

const getSourceColor = (sourceName) => {
  const s = String(sourceName || '').toLowerCase()
  if (s.includes('windows')) return 'linear-gradient(90deg, #2563eb 0%, #38bdf8 100%)'
  if (s.includes('linux') || s.includes('ssh')) return 'linear-gradient(90deg, #06b6d4 0%, #22d3ee 100%)'
  if (s.includes('fim')) return 'linear-gradient(90deg, #d97706 0%, #fbbf24 100%)'
  if (s.includes('network') || s.includes('syslog')) return 'linear-gradient(90deg, #7c3aed 0%, #c084fc 100%)'
  return 'linear-gradient(90deg, #059669 0%, #34d399 100%)'
}

const getSourceDot = (sourceName) => {
  const s = String(sourceName || '').toLowerCase()
  if (s.includes('windows')) return '#38bdf8'
  if (s.includes('linux') || s.includes('ssh')) return '#22d3ee'
  if (s.includes('fim')) return '#fbbf24'
  if (s.includes('network') || s.includes('syslog')) return '#c084fc'
  return '#34d399'
}

const ActivityTooltip = ({ active, payload, label }) => {
  if (!active || !payload?.length) return null
  return (
    <div className="soc-tooltip">
      <div className="soc-tooltip-title">{label} PKT Window</div>
      {payload.map((item) => (
        <div className="soc-tooltip-row" key={item.dataKey}>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, color: '#cbd5e1' }}>
            <span className="soc-dot" style={{ background: item.color }} />
            {item.name}
          </span>
          <strong>{formatExact(item.value)}</strong>
        </div>
      ))}
    </div>
  )
}

const DonutTooltip = ({ active, payload }) => {
  if (!active || !payload?.length) return null
  const entry = payload[0]?.payload
  if (!entry) return null
  return (
    <div className="soc-tooltip">
      <div className="soc-tooltip-row" style={{ marginTop: 0 }}>
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, color: '#cbd5e1' }}>
          <span className="soc-dot" style={{ background: entry.color }} />
          {entry.name}
        </span>
        <strong>{formatExact(entry.value)}</strong>
      </div>
    </div>
  )
}

export default function DashboardView({
  data,
  security,
  analytics,
  agents = [],
  openAlertsCount,
  onSelectAgent,
  onNavigate,
  onRefresh,
}) {
  const [sourceScale, setSourceScale] = useState('balanced')

  const sec = security || data?.security || {}

  const topRiskAgents = useMemo(() => {
    const raw =
      Array.isArray(sec.top_risk_agents) && sec.top_risk_agents.length > 0
        ? sec.top_risk_agents
        : agents
    return [...raw]
      .sort((a, b) => (Number(b.threat_score) || 0) - (Number(a.threat_score) || 0))
      .slice(0, 4)
  }, [sec.top_risk_agents, agents])

  const peakScore = useMemo(() => {
    const direct = sec.peak_risk_score ?? sec.peak_score ?? sec.max_score ?? sec.fleet_risk_score
    if (typeof direct === 'number') return Math.round(direct)
    if (topRiskAgents.length === 0) return 0
    return Math.round(Math.max(...topRiskAgents.map((a) => Number(a.threat_score) || 0)))
  }, [sec, topRiskAgents])

  const avgScore = useMemo(() => {
    const direct = sec.avg_risk_score ?? sec.avg_score ?? sec.average_score
    if (typeof direct === 'number') return Math.round(direct)
    const source = topRiskAgents.length > 0 ? topRiskAgents : agents
    if (source.length === 0) return 0
    const sum = source.reduce((acc, a) => acc + (Number(a.threat_score) || 0), 0)
    return Math.round(sum / source.length)
  }, [sec, topRiskAgents, agents])

  const criticalOpen = Number(
  sec.critical_open_alerts ?? sec.critical_open ?? sec.critical_alerts ?? sec.open_critical ?? 0)
const highOpen = Number(
  sec.high_open_alerts ?? sec.high_open ?? sec.high_alerts ?? sec.open_high ?? 0)
  const openAlerts = Number(
    sec.open_alerts ?? sec.total_open_alerts ?? openAlertsCount ?? criticalOpen + highOpen
  )
  const fimDrifts = Number(sec.active_fim_drifts ?? sec.fim_drifts ?? 0)
  const windowHours = sec.window_hours ?? 24

  const totalAgents = Number(data?.agents?.total ?? agents.length)
  const onlineAgents = Number(data?.agents?.online ?? 0)
  const offlineAgents = Number(data?.agents?.offline ?? Math.max(0, totalAgents - onlineAgents))

  const totalLogs = Number(data?.logs?.total ?? analytics?.total_logs ?? 0)
  const errLogs = Number(data?.logs?.error ?? 0)
  const warnLogs = Number(data?.logs?.warning ?? 0)
  const infoLogs = Number(data?.logs?.information ?? 0)
  const ratioTotal = Math.max(1, errLogs + warnLogs + infoLogs)
  const errPct = ((errLogs / ratioTotal) * 100).toFixed(1)
  const warnPct = ((warnLogs / ratioTotal) * 100).toFixed(1)
  const infoPct = ((infoLogs / ratioTotal) * 100).toFixed(1)

  const riskTheme = getRiskTheme(peakScore, sec.peak_risk_level)

  const timelineData = useMemo(() => {
    const raw = Array.isArray(analytics?.timeline_volume) ? analytics.timeline_volume : []
    return raw.map((b) => ({
      ...b,
      label: b.bucket_utc
        ? parseUTC(b.bucket_utc).toLocaleTimeString('en-PK', {
            timeZone: 'Asia/Karachi',
            hour: '2-digit',
            minute: '2-digit',
            hour12: false,
          })
        : b.time,
      volume: Number(b.volume) || 0,
      warnings: Number(b.warnings) || 0,
      errors: Number(b.errors) || 0,
    }))
  }, [analytics?.timeline_volume])

  const timelineTotals = useMemo(
    () =>
      timelineData.reduce(
        (acc, b) => ({
          volume: acc.volume + b.volume,
          warnings: acc.warnings + b.warnings,
          errors: acc.errors + b.errors,
        }),
        { volume: 0, warnings: 0, errors: 0 }
      ),
    [timelineData]
  )

  const severityRows = useMemo(() => {
    const buckets = {
      Error: { name: 'Error', value: 0, color: '#ef4444' },
      Warning: { name: 'Warning', value: 0, color: '#f59e0b' },
      Information: { name: 'Information', value: 0, color: '#3b82f6' },
    }
    const raw = Array.isArray(analytics?.severity_distribution)
      ? analytics.severity_distribution
      : []
    for (const item of raw) {
      const k = String(item.name || '').toLowerCase()
      const v = Number(item.value) || 0
      if (k.includes('err') || k.includes('crit') || k === 'high') buckets.Error.value += v
      else if (k.includes('warn') || k === 'medium') buckets.Warning.value += v
      else buckets.Information.value += v
    }
    const ordered = [buckets.Error, buckets.Warning, buckets.Information].filter((x) => x.value > 0)
    const sum = ordered.reduce((a, b) => a + b.value, 0) || 1
    return ordered.map((x) => ({
      ...x,
      pct: ((x.value / sum) * 100).toFixed(x.value / sum < 0.01 ? 1 : 0),
    }))
  }, [analytics?.severity_distribution])

  const sourceRows = useMemo(() => {
    const raw = Array.isArray(analytics?.top_sources) ? analytics.top_sources : []
    if (raw.length === 0) return []
    const maxVal = Math.max(1, ...raw.map((r) => Number(r.events) || 0))
    const totalSrc = Math.max(
      totalLogs,
      raw.reduce((acc, r) => acc + (Number(r.events) || 0), 0),
      1
    )
    const maxLog = Math.max(1, Math.log10(maxVal + 1))

    return raw.map((r) => {
      const events = Number(r.events) || 0
      const shareRaw = (events / totalSrc) * 100
      const shareLabel = events > 0 && shareRaw < 0.1 ? '<0.1%' : `${shareRaw.toFixed(shareRaw >= 10 ? 0 : 1)}%`
      const linearPct = (events / maxVal) * 100
      const logPct = events > 0 ? Math.max(6, (Math.log10(events + 1) / maxLog) * 100) : 0
      return {
        source: r.source || 'Unspecified',
        events,
        shareLabel,
        barWidth: sourceScale === 'linear' ? linearPct : logPct,
      }
    })
  }, [analytics?.top_sources, totalLogs, sourceScale])

  const lastUpdated = new Date().toLocaleTimeString('en-PK', {
    timeZone: 'Asia/Karachi',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: true,
  })

  return (
    <div className="soc-dash">
      {/* Slim Live Telemetry Bar */}
      <div className="soc-subbar">
        <div className="soc-subbar-left">
          <span className="soc-live-pill">
            <span className="soc-live-dot" />
            Live SOC Telemetry
          </span>
          <span className="soc-subbar-meta">
            {onlineAgents} of {totalAgents} endpoints active · Updated {lastUpdated} PKT
          </span>
        </div>
        <button type="button" className="soc-refresh-btn" onClick={onRefresh}>
          ↻ Refresh Metrics
        </button>
      </div>

      {/* Row 1: 5 Sleek Clickable KPI Cards */}
      <section className="soc-kpi-row">
        <button
          type="button"
          className="soc-card soc-kpi-card"
          style={{
            '--kpi-accent': offlineAgents > 0 ? '#f59e0b' : '#10b981',
            '--kpi-glow': offlineAgents > 0 ? 'rgba(245, 158, 11, 0.16)' : 'rgba(16, 185, 129, 0.16)',
          }}
          onClick={() => onNavigate?.('agents')}
        >
          <div className="soc-kpi-top">
            <span className="soc-kpi-label">Active Endpoints</span>
            <span
              className="soc-kpi-tag"
              style={{
                color: offlineAgents > 0 ? '#fcd34d' : '#6ee7b7',
                background: offlineAgents > 0 ? 'rgba(245,158,11,0.14)' : 'rgba(16,185,129,0.14)',
              }}
            >
              {offlineAgents === 0 ? '100% UP' : `${offlineAgents} OFF`}
            </span>
          </div>
          <div className="soc-kpi-value">
            {onlineAgents}
            <span className="soc-kpi-value-sub">/ {totalAgents}</span>
          </div>
          <div className="soc-kpi-foot">Tailscale / LAN mesh connected</div>
        </button>

        <button
          type="button"
          className="soc-card soc-kpi-card"
          style={{ '--kpi-accent': '#38bdf8', '--kpi-glow': 'rgba(56, 189, 248, 0.18)' }}
          onClick={() => onNavigate?.('logs')}
          title={`${formatExact(totalLogs)} total events`}
        >
          <div className="soc-kpi-top">
            <span className="soc-kpi-label">Total Events</span>
            <span className="soc-kpi-tag">INGESTED</span>
          </div>
          <div className="soc-kpi-value">{formatCompact(totalLogs)}</div>
          <div className="soc-kpi-foot">{formatExact(totalLogs)} indexed records</div>
        </button>

        <button
          type="button"
          className="soc-card soc-kpi-card"
          style={{
            '--kpi-accent': openAlerts > 0 ? '#ef4444' : '#10b981',
            '--kpi-glow': openAlerts > 0 ? 'rgba(239, 68, 68, 0.2)' : 'rgba(16, 185, 129, 0.14)',
          }}
          onClick={() => onNavigate?.('alerts')}
        >
          <div className="soc-kpi-top">
            <span className="soc-kpi-label">Open Alerts</span>
            <span
              className="soc-kpi-tag"
              style={{
                color: openAlerts > 0 ? '#fca5a5' : '#6ee7b7',
                background: openAlerts > 0 ? 'rgba(239,68,68,0.16)' : 'rgba(16,185,129,0.14)',
              }}
            >
              {openAlerts > 0 ? 'NEEDS TRIAGE' : 'CLEAR'}
            </span>
          </div>
          <div className="soc-kpi-value">{openAlerts}</div>
          <div className="soc-kpi-foot">
            <span style={{ color: '#f87171', fontWeight: 700 }}>{criticalOpen} critical</span>
            <span>·</span>
            <span style={{ color: '#fbbf24', fontWeight: 700 }}>{highOpen} high</span>
          </div>
        </button>

        <button
          type="button"
          className="soc-card soc-kpi-card"
          style={{
            '--kpi-accent': fimDrifts > 0 ? '#f59e0b' : '#10b981',
            '--kpi-glow': fimDrifts > 0 ? 'rgba(245, 158, 11, 0.18)' : 'rgba(16, 185, 129, 0.14)',
          }}
          onClick={() => onNavigate?.('configuration')}
        >
          <div className="soc-kpi-top">
            <span className="soc-kpi-label">FIM Drifts</span>
            <span
              className="soc-kpi-tag"
              style={{
                color: fimDrifts > 0 ? '#fde68a' : '#6ee7b7',
                background: fimDrifts > 0 ? 'rgba(245,158,11,0.14)' : 'rgba(16,185,129,0.14)',
              }}
            >
              {fimDrifts > 0 ? 'DRIFTED' : 'IN SYNC'}
            </span>
          </div>
          <div className="soc-kpi-value">{fimDrifts}</div>
          <div className="soc-kpi-foot">SHA-256 baseline monitoring</div>
        </button>

        <button
          type="button"
          className="soc-card soc-kpi-card"
          style={{ '--kpi-accent': '#a855f7', '--kpi-glow': 'rgba(168, 85, 247, 0.18)' }}
          onClick={() => onNavigate?.('logs')}
        >
          <div className="soc-kpi-top">
            <span className="soc-kpi-label">Error Rate</span>
            <span className="soc-kpi-tag">SEVERITY</span>
          </div>
          <div className="soc-kpi-value">{errPct}%</div>
          <div className="soc-kpi-foot">
            {formatCompact(errLogs)} err · {formatCompact(warnLogs)} warn
          </div>
          <div className="soc-ratio-bar">
            <div style={{ width: `${errPct}%`, background: '#ef4444' }} />
            <div style={{ width: `${warnPct}%`, background: '#f59e0b' }} />
            <div style={{ width: `${infoPct}%`, background: '#3b82f6' }} />
          </div>
        </button>
      </section>

      {/* Row 2: Hero Row — Risk Gauge + 24h Activity Area Chart */}
      <section className="soc-hero-row">
        <div className="soc-card soc-panel-pad soc-risk-card">
          <div className="soc-panel-head" style={{ marginBottom: 4 }}>
            <div>
              <h3 className="soc-panel-title">Peak Fleet Risk</h3>
              <p className="soc-panel-sub">Highest active endpoint threat score</p>
            </div>
            <span
              className="soc-risk-badge"
              style={{
                color: riskTheme.color,
                background: riskTheme.bg,
                border: `1px solid ${riskTheme.border}`,
              }}
            >
              {riskTheme.badge}
            </span>
          </div>

          <div className="soc-gauge-wrap">
            <svg viewBox="0 0 220 128" className="soc-gauge-svg" aria-label={`Peak Fleet Risk ${peakScore}`}>
              <defs>
                <linearGradient id="socRiskGrad" x1="0%" y1="0%" x2="100%" y2="0%">
                  <stop offset="0%" stopColor={riskTheme.start} />
                  <stop offset="100%" stopColor={riskTheme.end} />
                </linearGradient>
                <filter id="socRiskGlow" x="-25%" y="-25%" width="150%" height="150%">
                  <feGaussianBlur stdDeviation="3.5" result="blur" />
                  <feMerge>
                    <feMergeNode in="blur" />
                    <feMergeNode in="SourceGraphic" />
                  </feMerge>
                </filter>
              </defs>

              {/* Faint inner radar ring */}
              <path
                d="M 44 106 A 66 66 0 0 1 176 106"
                fill="none"
                stroke="rgba(148, 163, 184, 0.14)"
                strokeWidth="1.5"
                strokeDasharray="3 6"
              />
              {/* Track */}
              <path
                d="M 24 106 A 86 86 0 0 1 196 106"
                fill="none"
                stroke="rgba(148, 163, 184, 0.16)"
                strokeWidth="14"
                strokeLinecap="round"
              />
              {/* Active glowing arc */}
              {peakScore > 0 && (
                <path
                  d="M 24 106 A 86 86 0 0 1 196 106"
                  pathLength="100"
                  fill="none"
                  stroke="url(#socRiskGrad)"
                  strokeWidth="14"
                  strokeLinecap="round"
                  strokeDasharray={`${Math.max(2, Math.min(100, peakScore))} 100`}
                  filter="url(#socRiskGlow)"
                />
              )}

              <text x="110" y="90" textAnchor="middle" className="soc-gauge-score">
                {peakScore}
              </text>
              <text
                x="110"
                y="112"
                textAnchor="middle"
                className="soc-gauge-label"
                fill={riskTheme.color}
              >
                {riskTheme.label} RISK
              </text>
            </svg>
          </div>

          <div className="soc-risk-stats">
            <div className="soc-mini-stat">
              <span>Fleet Avg</span>
              <strong>{avgScore}/100</strong>
            </div>
            <div className="soc-mini-stat">
              <span>Window</span>
              <strong>{windowHours}h</strong>
            </div>
            <div className="soc-mini-stat">
              <span>Scale</span>
              <strong>0–100</strong>
            </div>
          </div>
        </div>

        <div className="soc-card soc-panel-pad">
          <div className="soc-panel-head">
            <div>
              <h3 className="soc-panel-title">24-Hour Event Activity</h3>
              <p className="soc-panel-sub">4-hour telemetry buckets in PKT (Asia/Karachi)</p>
            </div>
            <div className="soc-inline-legend">
              <span className="soc-legend-chip">
                <span className="soc-dot" style={{ background: '#38bdf8' }} />
                Total <strong>{formatCompact(timelineTotals.volume)}</strong>
              </span>
              <span className="soc-legend-chip">
                <span className="soc-dot" style={{ background: '#f59e0b' }} />
                Warn <strong>{formatCompact(timelineTotals.warnings)}</strong>
              </span>
              <span className="soc-legend-chip">
                <span className="soc-dot" style={{ background: '#ef4444' }} />
                Err <strong>{formatCompact(timelineTotals.errors)}</strong>
              </span>
            </div>
          </div>

          {timelineData.length > 0 ? (
            <div style={{ width: '100%', height: 210 }}>
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={timelineData} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                  <defs>
                    <linearGradient id="socVolGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#38bdf8" stopOpacity={0.34} />
                      <stop offset="95%" stopColor="#38bdf8" stopOpacity={0.01} />
                    </linearGradient>
                    <linearGradient id="socWarnGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#f59e0b" stopOpacity={0.28} />
                      <stop offset="95%" stopColor="#f59e0b" stopOpacity={0.01} />
                    </linearGradient>
                    <linearGradient id="socErrGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#ef4444" stopOpacity={0.35} />
                      <stop offset="95%" stopColor="#ef4444" stopOpacity={0.01} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 4" stroke="rgba(148,163,184,0.12)" vertical={false} />
                  <XAxis
                    dataKey="label"
                    stroke="#64748b"
                    tick={{ fill: '#94a3b8', fontSize: 11 }}
                    tickLine={false}
                    axisLine={{ stroke: 'rgba(148,163,184,0.16)' }}
                  />
                  <YAxis
                    stroke="#64748b"
                    tick={{ fill: '#94a3b8', fontSize: 11 }}
                    tickLine={false}
                    axisLine={false}
                    tickFormatter={(v) => formatCompact(v)}
                    allowDecimals={false}
                  />
                  <Tooltip content={<ActivityTooltip />} />
                  <Area
                    type="monotone"
                    dataKey="volume"
                    name="Total Logs"
                    stroke="#38bdf8"
                    strokeWidth={2.2}
                    fill="url(#socVolGrad)"
                    activeDot={{ r: 4, fill: '#38bdf8', stroke: '#0f172a', strokeWidth: 2 }}
                  />
                  <Area
                    type="monotone"
                    dataKey="warnings"
                    name="Warnings"
                    stroke="#f59e0b"
                    strokeWidth={1.8}
                    fill="url(#socWarnGrad)"
                    activeDot={{ r: 4, fill: '#f59e0b', stroke: '#0f172a', strokeWidth: 2 }}
                  />
                  <Area
                    type="monotone"
                    dataKey="errors"
                    name="Errors"
                    stroke="#ef4444"
                    strokeWidth={1.8}
                    fill="url(#socErrGrad)"
                    activeDot={{ r: 4, fill: '#ef4444', stroke: '#0f172a', strokeWidth: 2 }}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="soc-empty">No timeline events recorded in the last 24 hours.</div>
          )}
        </div>
      </section>

      {/* Row 3: Intelligence Row — Endpoints / Severity Donut / Sources */}
      <section className="soc-intel-row">
        {/* Top Risk Endpoints */}
        <div className="soc-card soc-panel-pad">
          <div className="soc-panel-head">
            <div>
              <h3 className="soc-panel-title">Top Risk Endpoints</h3>
              <p className="soc-panel-sub">Click any machine to inspect threat breakdown</p>
            </div>
            <span className="soc-kpi-tag">SCORE 0–100</span>
          </div>

          {topRiskAgents.length === 0 ? (
            <div className="soc-empty">No endpoints registered yet.</div>
          ) : (
            <div className="soc-endpoints-list">
              {topRiskAgents.map((ag, idx) => {
                const score = Math.max(0, Math.min(100, Math.round(Number(ag.threat_score) || 0)))
                const t = getRiskTheme(score, ag.risk_level)
                const isOnline = String(ag.status || '').toLowerCase() !== 'offline'
                return (
                  <button
                    type="button"
                    key={ag.agent_id || idx}
                    className="soc-endpoint-item"
                    onClick={() => onSelectAgent?.(ag)}
                  >
                    <div className="soc-endpoint-top">
                      <div className="soc-endpoint-id">
                        <span
                          className="soc-dot"
                          style={{
                            background: isOnline ? '#10b981' : '#64748b',
                            boxShadow: isOnline ? '0 0 7px rgba(16,185,129,0.7)' : 'none',
                          }}
                        />
                        <div style={{ minWidth: 0 }}>
                          <div className="soc-endpoint-host" title={ag.hostname}>
                            {ag.hostname || ag.agent_id}
                          </div>
                          <div className="soc-endpoint-sub" title={`${ag.ip_address || ''} · ${ag.os || ''}`}>
                            {ag.ip_address || 'N/A'} · {ag.os || 'Unknown OS'}
                          </div>
                        </div>
                      </div>
                      <span
                        className="soc-score-pill"
                        style={{
                          color: t.color,
                          background: t.bg,
                          borderColor: t.border,
                        }}
                      >
                        {score} · {t.badge}
                      </span>
                    </div>
                    <div className="soc-bar-track">
                      <div
                        className="soc-bar-fill"
                        style={{
                          width: `${score > 0 ? Math.max(4, score) : 0}%`,
                          background: `linear-gradient(90deg, ${t.start} 0%, ${t.end} 100%)`,
                          boxShadow: score > 0 ? `0 0 10px ${t.glow}` : 'none',
                        }}
                      />
                    </div>
                  </button>
                )
              })}
            </div>
          )}
        </div>

        {/* Modern Donut Chart */}
        <div className="soc-card soc-panel-pad">
          <div className="soc-panel-head" style={{ marginBottom: 4 }}>
            <div>
              <h3 className="soc-panel-title">Severity Distribution</h3>
              <p className="soc-panel-sub">Share of all indexed logs</p>
            </div>
          </div>

          {severityRows.length > 0 ? (
            <div className="soc-donut-layout">
              <div className="soc-donut-box">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={severityRows}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={52}
                      outerRadius={74}
                      paddingAngle={4}
                      cornerRadius={5}
                      stroke="none"
                    >
                      {severityRows.map((entry) => (
                        <Cell key={entry.name} fill={entry.color} />
                      ))}
                    </Pie>
                    <Tooltip content={<DonutTooltip />} />
                  </PieChart>
                </ResponsiveContainer>
                <div className="soc-donut-center">
                  <strong>{formatCompact(totalLogs)}</strong>
                  <span>EVENTS</span>
                </div>
              </div>

              <div className="soc-sev-list">
                {severityRows.map((row) => (
                  <div className="soc-sev-row" key={row.name}>
                    <span className="soc-sev-name">
                      <span className="soc-dot" style={{ background: row.color }} />
                      {row.name}
                    </span>
                    <span className="soc-sev-nums">
                      <strong>{formatExact(row.value)}</strong>
                      <span className="soc-sev-pct">{row.pct}%</span>
                    </span>
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <div className="soc-empty">No severity data yet.</div>
          )}
        </div>

        {/* Horizontal Ranked Event Sources */}
        <div className="soc-card soc-panel-pad">
          <div className="soc-panel-head">
            <div>
              <h3 className="soc-panel-title">Top Event Sources</h3>
              <p className="soc-panel-sub">
                {sourceScale === 'balanced'
                  ? 'Log-scaled bars highlight lower-volume alerts'
                  : 'Exact linear proportion by event volume'}
              </p>
            </div>
            <div className="soc-seg-toggle" role="group" aria-label="Source bar scale">
              <button
                type="button"
                className={`soc-seg-btn ${sourceScale === 'balanced' ? 'active' : ''}`}
                onClick={() => setSourceScale('balanced')}
              >
                Balanced
              </button>
              <button
                type="button"
                className={`soc-seg-btn ${sourceScale === 'linear' ? 'active' : ''}`}
                onClick={() => setSourceScale('linear')}
              >
                Linear
              </button>
            </div>
          </div>

          {sourceRows.length === 0 ? (
            <div className="soc-empty">No event sources ingested yet.</div>
          ) : (
            <div className="soc-sources-list">
              {sourceRows.map((row) => (
                <div key={row.source} title={`${row.source}: ${formatExact(row.events)} events (${row.shareLabel})`}>
                  <div className="soc-source-top">
                    <span className="soc-source-name">
                      <span className="soc-dot" style={{ background: getSourceDot(row.source) }} />
                      {row.source}
                    </span>
                    <span className="soc-source-meta">
                      <strong>{formatExact(row.events)}</strong>
                      <span className="soc-source-share">{row.shareLabel}</span>
                    </span>
                  </div>
                  <div className="soc-bar-track">
                    <div
                      className="soc-bar-fill"
                      style={{
                        width: `${row.barWidth}%`,
                        background: getSourceColor(row.source),
                      }}
                    />
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </section>
    </div>
  )
}