import React, { useEffect, useState, useCallback } from 'react'
import { ThreatScoreBadge } from './ThreatScoreBadge.jsx'
import './ThreatFeatures.css'

export default function IncidentSummaryModal({ alert, apiFetch, apiUrl, onClose }) {
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [error, setError] = useState('')
  const [copied, setCopied] = useState(false)

  const alertId = alert?._id || alert?.id

  const loadSummary = useCallback(
    async (refresh = false) => {
      if (!alertId) {
        setError('Missing alert ID.')
        setLoading(false)
        return
      }
      if (refresh) setRefreshing(true)
      else setLoading(true)
      setError('')

      try {
        const qs = refresh ? '?refresh=true' : ''
        const res = await apiFetch(
          `${apiUrl}/alerts/${encodeURIComponent(alertId)}/summary${qs}`,
          { method: 'POST' }
        )
        if (!res.ok) {
          const errBody = await res.json().catch(() => ({}))
          throw new Error(errBody.detail || `HTTP ${res.status}`)
        }
        const json = await res.json()
        setData(json)
      } catch (err) {
        setError(err.message || 'Failed to generate incident summary.')
      } finally {
        setLoading(false)
        setRefreshing(false)
      }
    },
    [alertId, apiFetch, apiUrl]
  )

  useEffect(() => {
    loadSummary(false)
  }, [loadSummary])

  useEffect(() => {
    const onKeyDown = (e) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [onClose])

  const handleCopy = async () => {
    if (!data) return
    const actions = (data.recommended_actions || [])
      .map((item, idx) => `${idx + 1}. ${item}`)
      .join('\n')
    const brief = [
      `Headline: ${data.headline}`,
      `Severity: ${data.severity} | MITRE: ${data.mitre?.id || 'N/A'} (${data.mitre?.technique_name || 'N/A'})`,
      `Host: ${data.agent_context?.hostname} (${data.agent_context?.ip_address}) | Threat Score: ${data.agent_context?.threat_score}/100 (${data.agent_context?.risk_level})`,
      '',
      `Summary:\n${data.summary}`,
      '',
      `Root Cause:\n${data.root_cause}`,
      '',
      `Potential Impact:\n${data.impact}`,
      '',
      `Recommended Actions:\n${actions}`,
    ].join('\n')

    try {
      await navigator.clipboard.writeText(brief)
      setCopied(true)
    } catch {
      const ta = document.createElement('textarea')
      ta.value = brief
      document.body.appendChild(ta)
      ta.select()
      document.execCommand('copy')
      document.body.removeChild(ta)
      setCopied(true)
    }
    setTimeout(() => setCopied(false), 1800)
  }

  const ips = data?.indicators?.ips || []
  const users = data?.indicators?.users || []
  const filePaths = data?.indicators?.file_paths || []
  const hasIocs = ips.length > 0 || users.length > 0 || filePaths.length > 0
  const mitreUrl =
    typeof data?.mitre?.url === 'string' && data.mitre.url.startsWith('https://')
      ? data.mitre.url
      : null

  return (
    <div className="summary-modal-overlay" onClick={onClose} role="dialog" aria-modal="true" aria-label="Incident Summary">
      <div className="summary-modal-card" onClick={(e) => e.stopPropagation()}>
        <div className="summary-modal-header">
          <div style={{ minWidth: 0 }}>
            <div className="summary-header-badges">
              <span className="summary-mode-pill">
                {data?.mode === 'llm'
                  ? `AI Summary · ${data.model || 'LLM'}`
                  : 'MITRE Playbook'}
              </span>
              {data?.mitre?.id && mitreUrl && (
                <a
                  href={mitreUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="summary-mitre-link"
                >
                  {data.mitre.id} · {data.mitre.tactic || 'ATT&CK'}
                </a>
              )}
              {data?.severity && (
                <span className="summary-mode-pill" style={{ background: '#1e293b', borderColor: '#334155', color: '#f8fafc' }}>
                  {data.severity}
                </span>
              )}
            </div>
            <h3 className="summary-modal-title">
              {data?.headline || alert?.title || 'Incident Analysis'}
            </h3>
          </div>
          <button type="button" className="summary-modal-close" onClick={onClose} aria-label="Close">
            ×
          </button>
        </div>

        <div className="summary-modal-body">
          {loading ? (
            <div className="summary-loading-box">
              Generating incident brief and OS-aware remediation playbook...
            </div>
          ) : error ? (
            <div className="summary-error-box">{error}</div>
          ) : (
            data && (
              <>
                {data.llm_fallback_reason && (
                  <div className="summary-fallback-note">{data.llm_fallback_reason}</div>
                )}

                <div className="summary-section">
                  <h4>Executive Summary</h4>
                  <p>{data.summary}</p>
                </div>

                <div className="summary-grid-two">
                  <div className="summary-section">
                    <h4>Likely Root Cause</h4>
                    <p>{data.root_cause}</p>
                  </div>
                  <div className="summary-section">
                    <h4>Potential Impact</h4>
                    <p>{data.impact}</p>
                  </div>
                </div>

                <div className="summary-section">
                  <h4>Endpoint Context</h4>
                  <div className="summary-context-row">
                    <div>
                      <div style={{ color: '#f8fafc', fontWeight: 600, fontSize: 13 }}>
                        {data.agent_context?.hostname} ({data.agent_context?.ip_address})
                      </div>
                      <div style={{ color: '#64748b', fontSize: 12 }}>
                        {data.agent_context?.os} · Source: {data.indicators?.source || 'Unknown'}
                        {data.indicators?.event_id ? ` · Event ID ${data.indicators.event_id}` : ''}
                      </div>
                    </div>
                    <ThreatScoreBadge
                      score={data.agent_context?.threat_score}
                      riskLevel={data.agent_context?.risk_level}
                    />
                  </div>
                </div>

                {hasIocs && (
                  <div className="summary-section">
                    <h4>Extracted Indicators</h4>
                    <div className="summary-chip-row">
                      {ips.map((ip) => (
                        <span key={`ip-${ip}`} className="summary-ioc-chip">IP: {ip}</span>
                      ))}
                      {users.map((u) => (
                        <span key={`u-${u}`} className="summary-ioc-chip">User: {u}</span>
                      ))}
                      {filePaths.map((fp) => (
                        <span key={`fp-${fp}`} className="summary-ioc-chip">Path: {fp}</span>
                      ))}
                    </div>
                  </div>
                )}

                <div className="summary-section">
                  <h4>Recommended Remediation Steps</h4>
                  <ol className="summary-actions-list">
                    {(data.recommended_actions || []).map((step, idx) => (
                      <li key={idx}>{step}</li>
                    ))}
                  </ol>
                </div>
              </>
            )
          )}
        </div>

        <div className="summary-modal-footer">
          <span className="summary-footer-meta">
            {data?.generated_at ? `Generated: ${new Date(data.generated_at).toLocaleString()}` : ''}
          </span>
          <div className="summary-footer-actions">
            <button
              type="button"
              className="summary-btn-secondary"
              disabled={loading || refreshing || !data}
              onClick={handleCopy}
            >
              {copied ? 'Copied!' : 'Copy Brief'}
            </button>
            <button
              type="button"
              className="summary-btn-secondary"
              disabled={loading || refreshing}
              onClick={() => loadSummary(true)}
            >
              {refreshing ? 'Regenerating...' : 'Regenerate'}
            </button>
            <button type="button" className="summary-btn-primary" onClick={onClose}>
              Close
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}