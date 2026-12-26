import React, { useCallback, useEffect, useState } from 'react'
import {
  AreaChart,
  Area,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  Cell,
} from 'recharts'
import SaveDashboardModal from './SaveDashboardModal.jsx'
import './CustomDashboardsView.css'

const OVERRIDE_RANGES = ['15m', '1h', '6h', '24h', '7d', '30d', 'all']

function levelColor(levelName) {
  const l = String(levelName || '').toLowerCase()
  if (l === 'critical' || l === 'error' || l === 'high') return '#f87171'
  if (l === 'warning' || l === 'warn') return '#fbbf24'
  if (l === 'information' || l === 'info') return '#38bdf8'
  return '#10b981'
}

function levelBadgeClass(levelName) {
  const l = String(levelName || '').toLowerCase()
  if (l === 'critical' || l === 'error' || l === 'high') return 'cd-lvl-pill cd-lvl-error'
  if (l === 'warning' || l === 'warn') return 'cd-lvl-pill cd-lvl-warning'
  if (l === 'information' || l === 'info') return 'cd-lvl-pill cd-lvl-info'
  return 'cd-lvl-pill cd-lvl-default'
}

function formatTs(ts) {
  if (!ts) return '—'
  const d = new Date(ts)
  if (Number.isNaN(d.getTime())) return String(ts)
  return d.toLocaleString()
}

function formatBucketTick(bucket) {
  if (!bucket) return ''
  const d = new Date(bucket)
  if (Number.isNaN(d.getTime())) return bucket
  const mm = String(d.getMonth() + 1).padStart(2, '0')
  const dd = String(d.getDate()).padStart(2, '0')
  const hh = String(d.getHours()).padStart(2, '0')
  const min = String(d.getMinutes()).padStart(2, '0')
  return `${mm}/${dd} ${hh}:${min}`
}

function csvSafeCell(val) {
  const str = val === null || val === undefined ? '' : String(val)
  const neutralized = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str
  return `"${neutralized.replace(/"/g, '""')}"`
}

function exportLogsCsv(dashboardName, logs) {
  const headers = ['timestamp', 'level', 'source', 'agent_id', 'hostname', 'event_id', 'log_name', 'message']
  const rows = [
    headers.map(csvSafeCell).join(','),
    ...logs.map((log) =>
      headers.map((h) => csvSafeCell(log[h])).join(',')
    ),
  ]
  const blob = new Blob([rows.join('\r\n')], { type: 'text/csv;charset=utf-8;' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  const slug = String(dashboardName || 'dashboard').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')
  a.href = url
  a.download = `sentinelcm-${slug || 'dashboard'}-${new Date().toISOString().slice(0, 10)}.csv`
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
  URL.revokeObjectURL(url)
}

function BreakdownBars({ title, items, labelKey, emptyText }) {
  const maxVal = items.length ? Math.max(...items.map((i) => i.count || 0), 1) : 1
  return (
    <div className="cd-card">
      <div className="cd-card-title">
        <span>{title}</span>
        <span className="cd-muted">Top {items.length || 0}</span>
      </div>
      {items.length === 0 ? (
        <div className="cd-empty" style={{ padding: '16px 0' }}>{emptyText}</div>
      ) : (
        <div className="cd-bar-list">
          {items.map((item, idx) => {
            const label = String(item[labelKey] ?? 'unknown')
            const pct = Math.max(4, Math.round(((item.count || 0) / maxVal) * 100))
            return (
              <div className="cd-bar-row" key={`${label}-${idx}`}>
                <div className="cd-bar-row-top">
                  <span className="cd-bar-name" title={label}>{label}</span>
                  <span className="cd-bar-count">{(item.count || 0).toLocaleString()}</span>
                </div>
                <div className="cd-bar-track">
                  <div className="cd-bar-fill" style={{ width: `${pct}%` }} />
                </div>
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}

export default function CustomDashboardsView({
  apiFetch,
  apiUrl,
  user,
  selectedIdFromParent = null,
  onClearParentSelection,
  onOpenInLogs,
  onSelectLog,
}) {
  const isAdmin = user?.role === 'admin'
  const username = user?.username || ''

  const [dashboards, setDashboards] = useState([])
  const [listLoading, setListLoading] = useState(true)
  const [listError, setListError] = useState('')

  const [selectedId, setSelectedId] = useState(selectedIdFromParent)
  const [dashData, setDashData] = useState(null)
  const [dataLoading, setDataLoading] = useState(false)
  const [dataError, setDataError] = useState('')

  const [overrideRange, setOverrideRange] = useState('') // '' = use saved default
  const [refreshTick, setRefreshTick] = useState(0)

  const [modalState, setModalState] = useState({ open: false, mode: 'create', target: null })
  const [detailLog, setDetailLog] = useState(null)

  const fetchList = useCallback(async (preferredId = null) => {
    setListLoading(true)
    setListError('')
    try {
      const res = await apiFetch(`${apiUrl}/custom-dashboards`)
      if (!res.ok) {
        const body = await res.json().catch(() => ({}))
        throw new Error(body.detail || `Failed to load dashboards (${res.status})`)
      }
      const body = await res.json()
      const items = body.dashboards || []
      setDashboards(items)
      setSelectedId((curr) => {
        if (preferredId && items.some((d) => d.id === preferredId)) return preferredId
        if (curr && items.some((d) => d.id === curr)) return curr
        return items[0]?.id || null
      })
    } catch (err) {
      setListError(err.message || 'Unable to load custom dashboards.')
    } finally {
      setListLoading(false)
    }
  }, [apiFetch, apiUrl])

  useEffect(() => {
    fetchList(selectedIdFromParent)
    if (selectedIdFromParent && onClearParentSelection) {
      onClearParentSelection()
    }
  }, [fetchList, selectedIdFromParent, onClearParentSelection])

  useEffect(() => {
    if (!selectedId) {
      setDashData(null)
      return
    }
    let cancelled = false
    async function run() {
      setDataLoading(true)
      setDataError('')
      try {
        const params = new URLSearchParams()
        if (overrideRange) params.set('override_range', overrideRange)
        const qs = params.toString()
        const res = await apiFetch(
          `${apiUrl}/custom-dashboards/${encodeURIComponent(selectedId)}/data${qs ? `?${qs}` : ''}`
        )
        if (!res.ok) {
          const body = await res.json().catch(() => ({}))
          throw new Error(body.detail || `Failed to query dashboard data (${res.status})`)
        }
        const payload = await res.json()
        if (!cancelled) setDashData(payload)
      } catch (err) {
        if (!cancelled) setDataError(err.message || 'Failed to load dashboard data.')
      } finally {
        if (!cancelled) setDataLoading(false)
      }
    }
    run()
    return () => {
      cancelled = true
    }
  }, [apiFetch, apiUrl, selectedId, overrideRange, refreshTick])

  useEffect(() => {
    if (!detailLog) return
    const onKey = (e) => {
      if (e.key === 'Escape') setDetailLog(null)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [detailLog])

  const activeDash = dashboards.find((d) => d.id === selectedId) || dashData?.dashboard || null
  const canModifyActive = Boolean(
    activeDash && (isAdmin || (activeDash.visibility !== 'shared' && activeDash.created_by === username))
  )

  function selectDashboard(id) {
    setSelectedId(id)
    setOverrideRange('')
  }

  async function handleDelete(dash) {
    if (!dash) return
    const ok = window.confirm(`Delete custom dashboard "${dash.name}"?`)
    if (!ok) return
    try {
      const res = await apiFetch(`${apiUrl}/custom-dashboards/${encodeURIComponent(dash.id)}`, {
        method: 'DELETE',
      })
      if (!res.ok) {
        const body = await res.json().catch(() => ({}))
        throw new Error(body.detail || `Delete failed (${res.status})`)
      }
      await fetchList()
    } catch (err) {
      setDataError(err.message || 'Failed to delete dashboard.')
    }
  }

  function handleSaved(saved) {
    setModalState({ open: false, mode: 'create', target: null })
    setOverrideRange('')
    fetchList(saved.id)
    setRefreshTick((t) => t + 1)
  }

  function handleRowClick(log) {
    if (onSelectLog) {
      onSelectLog(log)
    } else {
      setDetailLog(log)
    }
  }

  const summary = dashData?.summary || {
    total: 0,
    high_severity: 0,
    warnings: 0,
    unique_agents: 0,
    unique_sources: 0,
    unique_events: 0,
  }

  const effectiveRangeLabel = overrideRange
    ? `${overrideRange} (override)`
    : activeDash?.time_mode === 'fixed'
    ? 'Fixed Range'
    : `Last ${activeDash?.relative_range || '24h'}`

  return (
    <div className="cd-wrap">
      <div className="cd-header">
        <div>
          <h2>Custom Query Dashboards</h2>
          <p>Saved query blueprints executed live against MongoDB indexes — zero duplicate log storage.</p>
        </div>
        <div className="cd-header-actions">
          <button
            type="button"
            className="cd-btn"
            onClick={() => setRefreshTick((t) => t + 1)}
            disabled={!selectedId || dataLoading}
          >
            ↻ Refresh
          </button>
          <button
            type="button"
            className="cd-btn cd-btn-primary"
            onClick={() => setModalState({ open: true, mode: 'create', target: null })}
          >
            + New Dashboard
          </button>
        </div>
      </div>

      {listError && <div className="cd-alert-err">{listError}</div>}

      <div className="cd-layout">
        {/* Saved List */}
        <aside className="cd-sidebar">
          <div className="cd-sidebar-title">
            <span>Saved Views</span>
            <span>{dashboards.length}</span>
          </div>

          {listLoading ? (
            <div className="cd-empty" style={{ padding: '18px 8px' }}>Loading dashboards...</div>
          ) : dashboards.length === 0 ? (
            <div className="cd-empty" style={{ padding: '18px 8px' }}>
              No saved dashboards yet. Create one here or from Live Logs.
            </div>
          ) : (
            dashboards.map((d) => (
              <button
                type="button"
                key={d.id}
                className={`cd-list-item ${d.id === selectedId ? 'active' : ''}`}
                onClick={() => selectDashboard(d.id)}
              >
                <div className="cd-list-item-top">
                  <span className="cd-list-name" title={d.name}>{d.name}</span>
                  {d.is_preset ? (
                    <span className="cd-badge cd-badge-preset">Preset</span>
                  ) : (
                    <span
                      className={`cd-badge ${
                        d.visibility === 'shared' ? 'cd-badge-shared' : 'cd-badge-private'
                      }`}
                    >
                      {d.visibility}
                    </span>
                  )}
                </div>
                <div className="cd-query-preview" title={d.search || `level:${d.level}`}>
                  {d.search || `level:${d.level || 'all'} source:${d.source || 'all'}`}
                </div>
                <div className="cd-list-meta">
                  <span>{d.time_mode === 'fixed' ? 'Fixed' : `Rolling ${d.relative_range}`}</span>
                  <span>·</span>
                  <span>by {d.created_by}</span>
                </div>
              </button>
            ))
          )}
        </aside>

        {/* Active Dashboard View */}
        <section className="cd-main">
          {!activeDash ? (
            <div className="cd-card cd-empty">
              Select a saved dashboard from the left or create a new query view.
            </div>
          ) : (
            <>
              <div className="cd-card">
                <div className="cd-active-head">
                  <div style={{ minWidth: 0, flex: '1 1 260px' }}>
                    <div className="cd-active-title">
                      <h3>{activeDash.name}</h3>
                      <span
                        className={`cd-badge ${
                          activeDash.visibility === 'shared' ? 'cd-badge-shared' : 'cd-badge-private'
                        }`}
                      >
                        {activeDash.visibility}
                      </span>
                      {activeDash.is_preset && (
                        <span className="cd-badge cd-badge-preset">Preset</span>
                      )}
                    </div>
                    {activeDash.description && (
                      <p className="cd-active-desc">{activeDash.description}</p>
                    )}
                    <div className="cd-chips-row">
                      {activeDash.search && <span className="cd-chip">q: {activeDash.search}</span>}
                      {activeDash.level && activeDash.level !== 'all' && (
                        <span className="cd-chip">level: {activeDash.level}</span>
                      )}
                      {activeDash.source && activeDash.source !== 'all' && (
                        <span className="cd-chip">source: {activeDash.source}</span>
                      )}
                      {activeDash.agent_id && activeDash.agent_id !== 'all' && (
                        <span className="cd-chip">agent: {activeDash.agent_id}</span>
                      )}
                      {activeDash.event_id !== null && activeDash.event_id !== undefined && (
                        <span className="cd-chip">event_id: {activeDash.event_id}</span>
                      )}
                      <span className="cd-chip">window: {effectiveRangeLabel}</span>
                    </div>
                  </div>

                  <div className="cd-header-actions">
                    {onOpenInLogs && (
                      <button
                        type="button"
                        className="cd-btn cd-btn-sm"
                        onClick={() => onOpenInLogs(activeDash)}
                      >
                        ↗ Open in Live Logs
                      </button>
                    )}
                    <button
                      type="button"
                      className="cd-btn cd-btn-sm"
                      disabled={!dashData?.logs?.length}
                      onClick={() => exportLogsCsv(activeDash.name, dashData?.logs || [])}
                    >
                      ⤓ Export CSV
                    </button>
                    {canModifyActive && (
                      <>
                        <button
                          type="button"
                          className="cd-btn cd-btn-sm"
                          onClick={() =>
                            setModalState({ open: true, mode: 'edit', target: activeDash })
                          }
                        >
                          Edit
                        </button>
                        <button
                          type="button"
                          className="cd-btn cd-btn-sm cd-btn-danger"
                          onClick={() => handleDelete(activeDash)}
                        >
                          Delete
                        </button>
                      </>
                    )}
                  </div>
                </div>

                <div className="cd-toolbar">
                  <div className="cd-toolbar-group">
                    <span style={{ fontSize: 11, color: '#94a3b8', marginRight: 4 }}>
                      Quick window:
                    </span>
                    <button
                      type="button"
                      className={`cd-pill-btn ${overrideRange === '' ? 'active' : ''}`}
                      onClick={() => setOverrideRange('')}
                    >
                      Saved
                    </button>
                    {OVERRIDE_RANGES.map((rng) => (
                      <button
                        type="button"
                        key={rng}
                        className={`cd-pill-btn ${overrideRange === rng ? 'active' : ''}`}
                        onClick={() => setOverrideRange(rng)}
                      >
                        {rng}
                      </button>
                    ))}
                  </div>
                  <div style={{ fontSize: 11, color: '#64748b' }}>
                    {dataLoading
                      ? 'Querying MongoDB...'
                      : dashData?.generated_at
                      ? `Updated ${formatTs(dashData.generated_at)}`
                      : ''}
                  </div>
                </div>
              </div>

              {dataError && <div className="cd-alert-err">{dataError}</div>}

              {/* KPIs */}
              <div className="cd-kpi-grid">
                <div className="cd-kpi cd-kpi-accent">
                  <div className="cd-kpi-label">Matching Events</div>
                  <div className="cd-kpi-value">{summary.total.toLocaleString()}</div>
                  <div className="cd-kpi-sub">{effectiveRangeLabel}</div>
                </div>
                <div className="cd-kpi cd-kpi-danger">
                  <div className="cd-kpi-label">High / Error Events</div>
                  <div className="cd-kpi-value">{summary.high_severity.toLocaleString()}</div>
                  <div className="cd-kpi-sub">Critical, Error, High</div>
                </div>
                <div className="cd-kpi cd-kpi-warn">
                  <div className="cd-kpi-label">Warnings</div>
                  <div className="cd-kpi-value">{summary.warnings.toLocaleString()}</div>
                  <div className="cd-kpi-sub">Warning severity</div>
                </div>
                <div className="cd-kpi cd-kpi-ok">
                  <div className="cd-kpi-label">Affected Agents</div>
                  <div className="cd-kpi-value">{summary.unique_agents.toLocaleString()}</div>
                  <div className="cd-kpi-sub">
                    {summary.unique_sources} sources · {summary.unique_events} event IDs
                  </div>
                </div>
              </div>

              {/* Charts */}
              <div className="cd-charts-grid">
                <div className="cd-card">
                  <div className="cd-card-title">
                    <span>Event Volume Timeline</span>
                    <span className="cd-muted">
                      {dashData?.window
                        ? `${dashData.window.bucket_size} ${dashData.window.bucket_unit} buckets`
                        : ''}
                    </span>
                  </div>
                  {(dashData?.timeline || []).length === 0 ? (
                    <div className="cd-empty" style={{ height: 220, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                      No events recorded in this time window.
                    </div>
                  ) : (
                    <div style={{ width: '100%', height: 240, minWidth: 0 }}>
                      <ResponsiveContainer width="100%" height={240}>
                        <AreaChart data={dashData.timeline} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                          <defs>
                            <linearGradient id="cdTimelineGrad" x1="0" y1="0" x2="0" y2="1">
                              <stop offset="5%" stopColor="#10b981" stopOpacity={0.45} />
                              <stop offset="95%" stopColor="#10b981" stopOpacity={0.02} />
                            </linearGradient>
                          </defs>
                          <CartesianGrid stroke="rgba(148,163,184,0.12)" strokeDasharray="3 3" />
                          <XAxis
                            dataKey="bucket"
                            tickFormatter={formatBucketTick}
                            stroke="#64748b"
                            tick={{ fill: '#94a3b8', fontSize: 11 }}
                            minTickGap={24}
                          />
                          <YAxis
                            allowDecimals={false}
                            stroke="#64748b"
                            tick={{ fill: '#94a3b8', fontSize: 11 }}
                          />
                          <Tooltip
                            labelFormatter={(lbl) => formatTs(lbl)}
                            contentStyle={{
                              backgroundColor: '#0f172a',
                              border: '1px solid rgba(148,163,184,0.3)',
                              borderRadius: 8,
                              color: '#f8fafc',
                              fontSize: 12,
                            }}
                          />
                          <Area
                            type="monotone"
                            dataKey="count"
                            name="Events"
                            stroke="#10b981"
                            strokeWidth={2}
                            fillOpacity={1}
                            fill="url(#cdTimelineGrad)"
                          />
                        </AreaChart>
                      </ResponsiveContainer>
                    </div>
                  )}
                </div>

                <div className="cd-card">
                  <div className="cd-card-title">
                    <span>Severity Breakdown</span>
                  </div>
                  {(dashData?.by_level || []).length === 0 ? (
                    <div className="cd-empty" style={{ height: 220, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                      No level distribution.
                    </div>
                  ) : (
                    <div style={{ width: '100%', height: 240, minWidth: 0 }}>
                      <ResponsiveContainer width="100%" height={240}>
                        <BarChart data={dashData.by_level} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                          <CartesianGrid stroke="rgba(148,163,184,0.12)" strokeDasharray="3 3" />
                          <XAxis
                            dataKey="name"
                            stroke="#64748b"
                            tick={{ fill: '#94a3b8', fontSize: 11 }}
                          />
                          <YAxis
                            allowDecimals={false}
                            stroke="#64748b"
                            tick={{ fill: '#94a3b8', fontSize: 11 }}
                          />
                          <Tooltip
                            contentStyle={{
                              backgroundColor: '#0f172a',
                              border: '1px solid rgba(148,163,184,0.3)',
                              borderRadius: 8,
                              color: '#f8fafc',
                              fontSize: 12,
                            }}
                          />
                          <Bar dataKey="count" name="Events" radius={[5, 5, 0, 0]}>
                            {dashData.by_level.map((entry, idx) => (
                              <Cell key={`${entry.name}-${idx}`} fill={levelColor(entry.name)} />
                            ))}
                          </Bar>
                        </BarChart>
                      </ResponsiveContainer>
                    </div>
                  )}
                </div>
              </div>

              {/* Breakdowns */}
              <div className="cd-break-grid">
                <BreakdownBars
                  title="Top Agents"
                  items={dashData?.top_agents || []}
                  labelKey="name"
                  emptyText="No agent activity."
                />
                <BreakdownBars
                  title="Top Sources"
                  items={dashData?.top_sources || []}
                  labelKey="name"
                  emptyText="No sources matched."
                />
                <BreakdownBars
                  title="Top Event IDs"
                  items={dashData?.top_event_ids || []}
                  labelKey="event_id"
                  emptyText="No numeric event IDs."
                />
              </div>

              {/* Recent Matching Logs */}
              <div className="cd-card">
                <div className="cd-card-title">
                  <span>Recent Matching Logs</span>
                  <span className="cd-muted">
                    Showing {(dashData?.logs || []).length} of {summary.total.toLocaleString()} (click row for JSON)
                  </span>
                </div>
                {(dashData?.logs || []).length === 0 ? (
                  <div className="cd-empty">No logs match this query in the selected time window.</div>
                ) : (
                  <div className="cd-table-wrap">
                    <table className="cd-table">
                      <thead>
                        <tr>
                          <th>Timestamp</th>
                          <th>Level</th>
                          <th>Agent</th>
                          <th>Source</th>
                          <th>Event ID</th>
                          <th>Message</th>
                        </tr>
                      </thead>
                      <tbody>
                        {dashData.logs.map((log, idx) => (
                          <tr key={log._id || idx} onClick={() => handleRowClick(log)}>
                            <td style={{ whiteSpace: 'nowrap' }}>{formatTs(log.timestamp)}</td>
                            <td>
                              <span className={levelBadgeClass(log.level)}>{log.level || 'N/A'}</span>
                            </td>
                            <td style={{ whiteSpace: 'nowrap' }}>{log.hostname || log.agent_id}</td>
                            <td style={{ whiteSpace: 'nowrap' }}>{log.source}</td>
                            <td>{log.event_id ?? '—'}</td>
                            <td className="cd-msg-cell" title={log.message}>{log.message}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </>
          )}
        </section>
      </div>

      {/* Create / Edit Modal */}
      {modalState.open && (
        <SaveDashboardModal
          key={`${modalState.mode}-${modalState.target?.id || 'new'}`}
          apiFetch={apiFetch}
          apiUrl={apiUrl}
          isAdmin={isAdmin}
          mode={modalState.mode}
          dashboardId={modalState.target?.id || null}
          initialValues={modalState.target || {}}
          onClose={() => setModalState({ open: false, mode: 'create', target: null })}
          onSaved={handleSaved}
        />
      )}

      {/* Fallback Log Detail Modal */}
      {detailLog && (
        <div className="cd-modal-backdrop" onClick={() => setDetailLog(null)}>
          <div className="cd-modal" onClick={(e) => e.stopPropagation()}>
            <div className="cd-modal-head">
              <h3>Log Event Details</h3>
              <button type="button" className="cd-btn cd-btn-sm" onClick={() => setDetailLog(null)}>
                ✕
              </button>
            </div>
            <pre className="cd-log-pre">{JSON.stringify(detailLog, null, 2)}</pre>
            <div className="cd-modal-foot">
              <button type="button" className="cd-btn" onClick={() => setDetailLog(null)}>
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}