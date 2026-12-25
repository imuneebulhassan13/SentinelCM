import React from 'react'
import './ThreatFeatures.css'

const GAUGE_ARC_LENGTH = Math.PI * 72 // semicircle radius 72

function getRiskMeta(score, explicitLevel) {
  const num = Number.isFinite(Number(score)) ? Math.max(0, Math.min(100, Math.round(Number(score)))) : 0
  const level =
    explicitLevel ||
    (num >= 75 ? 'Critical' : num >= 50 ? 'High' : num >= 20 ? 'Medium' : 'Low')
  const key = String(level).toLowerCase()

  if (key === 'critical') return { score: num, level: 'Critical', cls: 'threat-tier-critical', color: '#ef4444' }
  if (key === 'high') return { score: num, level: 'High', cls: 'threat-tier-high', color: '#f97316' }
  if (key === 'medium') return { score: num, level: 'Medium', cls: 'threat-tier-medium', color: '#f59e0b' }
  return { score: num, level: 'Low', cls: 'threat-tier-low', color: '#10b981' }
}

function formatBreakdownTitle(score, level, breakdown) {
  if (!breakdown || typeof breakdown !== 'object') {
    return `Threat Score: ${score}/100 (${level})`
  }
  const lines = [
    `Threat Score: ${score}/100 (${level})`,
    `• Alert points: ${breakdown.alert_points ?? 0} (Open: ${breakdown.open_alerts ?? 0})`,
    `• FIM drift points: ${breakdown.fim_drift_points ?? 0} (Active drifts: ${breakdown.active_fim_drifts ?? 0})`,
    `• Multi-stage bonus: +${breakdown.multi_stage_bonus ?? 0}`,
  ]
  if (Array.isArray(breakdown.mitre_techniques) && breakdown.mitre_techniques.length > 0) {
    lines.push(`• MITRE: ${breakdown.mitre_techniques.join(', ')}`)
  }
  if (breakdown.window_hours) {
    lines.push(`• Full-weight window: ${breakdown.window_hours}h`)
  }
  return lines.join('\n')
}

export function ThreatScoreBadge({ score = 0, riskLevel, breakdown, showBar = true }) {
  const meta = getRiskMeta(score, riskLevel)
  const tooltip = formatBreakdownTitle(meta.score, meta.level, breakdown)

  return (
    <span className="threat-badge-wrap" title={tooltip}>
      {showBar && (
        <span className="threat-bar-track" aria-hidden="true">
          <span
            className="threat-bar-fill"
            style={{ width: `${meta.score}%`, backgroundColor: meta.color }}
          />
        </span>
      )}
      <span className={`threat-score-pill ${meta.cls}`}>
        <span
          className="threat-score-dot"
          style={{ backgroundColor: meta.color }}
          aria-hidden="true"
        />
        {meta.score} · {meta.level}
      </span>
    </span>
  )
}

export function FleetRiskPanel({ security, onSelectAgent }) {
  if (!security) return null

  const maxMeta = getRiskMeta(security.max_threat_score, security.fleet_risk_level)
  const dashOffset = GAUGE_ARC_LENGTH * (1 - maxMeta.score / 100)
  const topAgents = Array.isArray(security.top_risk_agents) ? security.top_risk_agents : []

  return (
    <section className="fleet-risk-panel" aria-label="Fleet Risk Posture">
      <div className="fleet-gauge-box">
        <span className="fleet-gauge-title">Peak Fleet Risk</span>
        <svg className="fleet-gauge-svg" viewBox="0 0 200 112" role="img" aria-label={`Peak threat score ${maxMeta.score} out of 100 (${maxMeta.level})`}>
          <path
            d="M 28 92 A 72 72 0 0 1 172 92"
            fill="none"
            stroke="#1e293b"
            strokeWidth="14"
            strokeLinecap="round"
          />
          <path
            d="M 28 92 A 72 72 0 0 1 172 92"
            fill="none"
            stroke={maxMeta.color}
            strokeWidth="14"
            strokeLinecap="round"
            strokeDasharray={GAUGE_ARC_LENGTH}
            strokeDashoffset={dashOffset}
            style={{ transition: 'stroke-dashoffset 0.35s ease, stroke 0.25s ease' }}
          />
          <text x="100" y="82" textAnchor="middle" className="fleet-gauge-value">
            {maxMeta.score}
          </text>
          <text
            x="100"
            y="102"
            textAnchor="middle"
            className="fleet-gauge-sub"
            fill={maxMeta.color}
          >
            {maxMeta.level} Risk
          </text>
        </svg>
        <div className="fleet-gauge-meta">
          Avg Score: <strong>{security.average_threat_score ?? 0}</strong>/100 · {security.window_hours ?? 24}h window
        </div>
      </div>

      <div className="fleet-right-col">
        <div className="fleet-stats-row">
          <div className="fleet-stat-card">
            <span className="fleet-stat-label">Open Alerts</span>
            <span className="fleet-stat-val">
              {Number(security.open_alerts ?? 0).toLocaleString()}
            </span>
          </div>
          <div className="fleet-stat-card">
            <span className="fleet-stat-label">Critical Open</span>
            <span className="fleet-stat-val" style={{ color: '#f87171' }}>
              {Number(security.critical_open_alerts ?? 0).toLocaleString()}
            </span>
          </div>
          <div className="fleet-stat-card">
            <span className="fleet-stat-label">High Open</span>
            <span className="fleet-stat-val" style={{ color: '#fb923c' }}>
              {Number(security.high_open_alerts ?? 0).toLocaleString()}
            </span>
          </div>
          <div className="fleet-stat-card">
            <span className="fleet-stat-label">Active FIM Drifts</span>
            <span className="fleet-stat-val" style={{ color: (security.active_fim_drifts ?? 0) > 0 ? '#facc15' : '#6ee7b7' }}>
              {Number(security.active_fim_drifts ?? 0).toLocaleString()}
            </span>
          </div>
        </div>

        <div className="fleet-top-list">
          <div className="fleet-top-header">
            <span>Top Risk Endpoints</span>
            <span>Score (0–100)</span>
          </div>
          {topAgents.length === 0 ? (
            <div className="fleet-top-row">
              <span className="fleet-host-sub">No agents registered yet.</span>
            </div>
          ) : (
            topAgents.map((ag) => {
              const isOnline = String(ag.status || '').toLowerCase() === 'online'
              const clickable = typeof onSelectAgent === 'function'
              const inner = (
                <>
                  <div className="fleet-host-info">
                    <span
                      className="fleet-status-dot"
                      style={{ backgroundColor: isOnline ? '#10b981' : '#64748b' }}
                      title={isOnline ? 'Online' : 'Offline'}
                    />
                    <div style={{ minWidth: 0 }}>
                      <div className="fleet-host-name">{ag.hostname || ag.agent_id}</div>
                      <div className="fleet-host-sub">
                        {ag.ip_address || 'N/A'} · {ag.os || 'Unknown OS'}
                      </div>
                    </div>
                  </div>
                  <ThreatScoreBadge
                    score={ag.threat_score}
                    riskLevel={ag.risk_level}
                    breakdown={ag.score_breakdown}
                  />
                </>
              )

              return clickable ? (
                <button
                  key={ag.agent_id}
                  type="button"
                  className="fleet-top-row fleet-top-row-btn"
                  onClick={() => onSelectAgent(ag)}
                >
                  {inner}
                </button>
              ) : (
                <div key={ag.agent_id} className="fleet-top-row">
                  {inner}
                </div>
              )
            })
          )}
        </div>
      </div>
    </section>
  )
}