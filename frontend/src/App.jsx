import React, { useState, useEffect, useMemo, useCallback, useRef } from 'react'
import {
  Cell,
  Legend,
  Bar,
  BarChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import './App.css'
import Login from './login.jsx'

const API_URL = `http://${window.location.hostname}:8000`
const WS_URL = `ws://${window.location.hostname}:8000/ws/events`

const SEVERITY_COLOR_MAP = {
  Error: '#ef4444',
  CRITICAL: '#ef4444',
  ERROR: '#ef4444',
  Warning: '#f59e0b',
  WARNING: '#f59e0b',
  Information: '#3b82f6',
  INFORMATION: '#3b82f6',
  Info: '#10b981',
}

const parseUTC = (dateString) => {
  if (!dateString) return null
  const rawStr = String(dateString).trim().replace(' ', 'T')
  const hasOffset = /Z$/i.test(rawStr) || /[+-]\d{2}:?\d{2}$/.test(rawStr)
  const dt = new Date(hasOffset ? rawStr : `${rawStr}Z`)
  return isNaN(dt.getTime()) ? new Date(dateString) : dt
}

const formatPST = (dateString) => {
  const dt = parseUTC(dateString)
  if (!dt || isNaN(dt.getTime())) return 'N/A'
  return dt.toLocaleString('en-PK', {
    timeZone: 'Asia/Karachi',
    hour12: true,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  })
}

const timeAgo = (dateString) => {
  const dt = parseUTC(dateString)
  if (!dt || isNaN(dt.getTime())) return ''
  const secs = Math.max(0, Math.floor((Date.now() - dt.getTime()) / 1000))
  if (secs < 60) return `${secs}s ago`
  const mins = Math.floor(secs / 60)
  if (mins < 60) return `${mins}m ago`
  const hrs = Math.floor(mins / 60)
  if (hrs < 24) return `${hrs}h ago`
  return `${Math.floor(hrs / 24)}d ago`
}

const getFimStatusBadge = (base) => {
  if (base.status === 'restore_required') {
    return { label: 'Restore Queued', cls: 'restore_required', isDrifted: false }
  }
  if (base.drift === true || base.status === 'Drift Detected' || base.status === 'drift_detected') {
    return { label: 'Drift Detected', cls: 'error', isDrifted: true }
  }
  return { label: base.status || 'In Sync', cls: 'information', isDrifted: false }
}

function App() {
  const [isAuthenticated, setIsAuthenticated] = useState(false)
  const [authChecking, setAuthChecking] = useState(true)
  const [userRole, setUserRole] = useState('analyst')
  const [currentUser, setCurrentUser] = useState(null)

  const [data, setData] = useState(null)
  const [error, setError] = useState(null)
  const [statusNotice, setStatusNotice] = useState('')
  const [activePage, setActivePage] = useState('dashboard')

  const [logs, setLogs] = useState([])
  const [logsLoading, setLogsLoading] = useState(false)
  const [logSearch, setLogSearch] = useState('')
  const [logLevel, setLogLevel] = useState('all')
  const [logSource, setLogSource] = useState('all')

  const [alerts, setAlerts] = useState([])
  const [agents, setAgents] = useState([])
  const [baselines, setBaselines] = useState([])
  const [selectedItem, setSelectedItem] = useState(null)

  const [analytics, setAnalytics] = useState({
    total_logs: 0,
    severity_distribution: [],
    top_sources: [],
  })

  // Keep latest filter values available inside the persistent WebSocket handler
  const filtersRef = useRef({ logSearch: '', logLevel: 'all', logSource: 'all' })
  useEffect(() => {
    filtersRef.current = { logSearch, logLevel, logSource }
  }, [logSearch, logLevel, logSource])

  const agentsMap = useMemo(() => {
    const map = {}
    for (const ag of agents) {
      if (ag.agent_id) map[ag.agent_id] = ag
    }
    return map
  }, [agents])

  const getAgentLabel = (agentId) => {
    if (!agentId) return { name: 'N/A', sub: '' }
    const found = agentsMap[agentId]
    const shortId = agentId.length > 10 ? `${agentId.slice(0, 8)}...` : agentId
    if (found?.hostname) return { name: found.hostname, sub: shortId }
    return { name: shortId, sub: '' }
  }

  const exportToCSV = (dataList, filename = 'sentinelcm_export.csv') => {
    if (!dataList || dataList.length === 0) return
    const keySet = new Set()
    dataList.forEach((row) => {
      Object.keys(row || {}).forEach((k) => {
        if (k !== '_id') keySet.add(k)
      })
    })
    const headers = Array.from(keySet)
    const csvRows = [headers.join(',')]

    for (const row of dataList) {
      const values = headers.map((header) => {
        const val = row[header] === undefined || row[header] === null ? '' : row[header]
        return `"${String(val).replace(/"/g, '""')}"`
      })
      csvRows.push(values.join(','))
    }

    const blob = new Blob([csvRows.join('\n')], { type: 'text/csv;charset=utf-8;' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.setAttribute('href', url)
    link.setAttribute('download', filename)
    document.body.appendChild(link)
    link.click()
    document.body.removeChild(link)
    URL.revokeObjectURL(url)
  }

  const apiFetch = useCallback(
    async (url, options = {}) => {
      const token = localStorage.getItem('token')
      const response = await fetch(url, {
        ...options,
        headers: {
          ...options.headers,
          Authorization: `Bearer ${token}`,
          'x-user-role': userRole,
        },
      })

      if (response.status === 401) {
        localStorage.removeItem('token')
        setIsAuthenticated(false)
        throw new Error('Session expired.')
      }
      return response
    },
    [userRole]
  )

  const checkSession = useCallback(() => {
    const token = localStorage.getItem('token')
    if (!token) {
      setIsAuthenticated(false)
      setAuthChecking(false)
      return
    }

    fetch(`${API_URL}/auth/me`, {
      headers: { Authorization: `Bearer ${token}` },
    })
      .then(async (res) => {
        if (res.ok) {
          const userData = await res.json()
          setCurrentUser(userData)
          if (userData.role) setUserRole(userData.role.toLowerCase())
          setIsAuthenticated(true)
        } else {
          localStorage.removeItem('token')
          setIsAuthenticated(false)
        }
      })
      .catch(() => setIsAuthenticated(false))
      .finally(() => setAuthChecking(false))
  }, [])

  useEffect(() => {
    checkSession()
  }, [checkSession])

  useEffect(() => {
    const onKeyDown = (e) => {
      if (e.key === 'Escape') setSelectedItem(null)
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [])

  // Keep agents loaded globally so Logs / Alerts / FIM show real Hostnames
  const fetchAgents = useCallback(async () => {
    try {
      const res = await apiFetch(`${API_URL}/agents/`)
      if (res.ok) {
        const result = await res.json()
        setAgents(result.agents || result || [])
      }
    } catch (e) {
      console.error(e)
    }
  }, [apiFetch])

  useEffect(() => {
    if (!isAuthenticated) return
    fetchAgents()
    const timer = setInterval(fetchAgents, 5000)
    return () => clearInterval(timer)
  }, [isAuthenticated, fetchAgents])

  // Real-time WebSocket stream with filter matching, dedupe, and memory cap
  useEffect(() => {
    if (!isAuthenticated) return
    const socket = new WebSocket(WS_URL)

    socket.onmessage = (event) => {
      try {
        const payload = JSON.parse(event.data)
        if (payload.event_type === 'NEW_LOG' && payload.data) {
          const newLog = payload.data
          const { logSearch: s, logLevel: lvl, logSource: src } = filtersRef.current
          if (lvl !== 'all' && (newLog.level || '').toLowerCase() !== lvl.toLowerCase()) return
          if (src !== 'all' && (newLog.source || '').toLowerCase() !== src.toLowerCase()) return
          if (s.trim()) {
            const q = s.trim().toLowerCase()
            const hay = `${newLog.log_name || ''} ${newLog.message || ''} ${newLog.source || ''} ${newLog.agent_id || ''}`.toLowerCase()
            if (!hay.includes(q)) return
          }
          setLogs((prev) => {
            if (newLog._id && prev.some((l) => l._id === newLog._id)) return prev
            return [newLog, ...prev]
              .sort((a, b) => (parseUTC(b.timestamp) || 0) - (parseUTC(a.timestamp) || 0))
              .slice(0, 250)
          })
        } else if (payload.event_type === 'NEW_ALERT' && payload.data) {
          const newAlert = payload.data
          setAlerts((prev) => {
            if (newAlert._id && prev.some((a) => a._id === newAlert._id)) return prev
            return [newAlert, ...prev].slice(0, 200)
          })
        }
      } catch (err) {
        console.error(err)
      }
    }

    return () => {
      if (socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CONNECTING) {
        socket.close()
      }
    }
  }, [isAuthenticated])

  const fetchDashboard = useCallback(async () => {
    try {
      setError(null)
      const [sumRes, anaRes] = await Promise.all([
        apiFetch(`${API_URL}/dashboard/summary`),
        apiFetch(`${API_URL}/analytics/summary`),
      ])
      if (sumRes.ok) setData(await sumRes.json())
      if (anaRes.ok) setAnalytics(await anaRes.json())
    } catch (err) {
      setError(err.message)
    }
  }, [apiFetch])

  const fetchLogs = useCallback(async () => {
    setLogsLoading(true)
    try {
      const params = new URLSearchParams()
      if (logSearch.trim()) params.append('search', logSearch.trim())
      if (logLevel !== 'all') params.append('level', logLevel)
      if (logSource !== 'all') params.append('source', logSource)

      const res = await apiFetch(`${API_URL}/logs/${params.toString() ? `?${params.toString()}` : ''}`)
      if (res.ok) {
        const result = await res.json()
        const rawLogs = result.logs || result || []
        const sorted = [...rawLogs].sort(
          (a, b) => (parseUTC(b.timestamp) || 0) - (parseUTC(a.timestamp) || 0)
        )
        setLogs(sorted)
      }
    } catch (e) {
      console.error(e)
    } finally {
      setLogsLoading(false)
    }
  }, [apiFetch, logSearch, logLevel, logSource])

  const fetchAlerts = useCallback(async () => {
    try {
      const res = await apiFetch(`${API_URL}/alerts/`)
      if (res.ok) {
        const result = await res.json()
        setAlerts(result.alerts || result || [])
      }
    } catch (e) {
      console.error(e)
    }
  }, [apiFetch])

  const fetchBaselines = useCallback(async () => {
    try {
      const res = await apiFetch(`${API_URL}/fim/baselines`)
      if (res.ok) {
        const result = await res.json()
        setBaselines(result.baselines || result || [])
      }
    } catch (e) {
      console.error(e)
    }
  }, [apiFetch])

  useEffect(() => {
    if (!isAuthenticated || activePage !== 'dashboard') return
    fetchDashboard()
  }, [isAuthenticated, activePage, fetchDashboard])

  useEffect(() => {
    if (!isAuthenticated || activePage !== 'logs') return
    fetchLogs()
  }, [isAuthenticated, activePage, fetchLogs])

  useEffect(() => {
    if (!isAuthenticated || activePage !== 'alerts') return
    fetchAlerts()
  }, [isAuthenticated, activePage, fetchAlerts])

  useEffect(() => {
    if (!isAuthenticated || activePage !== 'configuration') return
    fetchBaselines()
    const timer = setInterval(fetchBaselines, 4000)
    return () => clearInterval(timer)
  }, [isAuthenticated, activePage, fetchBaselines])

  const handleRestore = async (e, agentId, filePath) => {
    e.stopPropagation()
    setStatusNotice('')
    try {
      const res = await apiFetch(`${API_URL}/fim/restore`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ agent_id: agentId, file_path: filePath }),
      })
      if (res.ok) {
        setStatusNotice(`Restore command queued for ${filePath}`)
        fetchBaselines()
      } else {
        setStatusNotice(`Restore failed (${res.status})`)
      }
    } catch (err) {
      setStatusNotice(`Restore error: ${err.message}`)
    }
  }

  if (authChecking) {
    return (
      <div className="loading">
        <h2>SentinelCM</h2>
        <p>Checking session...</p>
      </div>
    )
  }

  if (!isAuthenticated) {
    return (
      <Login
        onLogin={() => {
          setAuthChecking(true)
          checkSession()
        }}
      />
    )
  }

  return (
    <div className="app-layout">
      <aside className="sidebar">
        <div className="sidebar-brand">
          <div className="brand-icon">SC</div>
          <div>
            <h1>SentinelCM</h1>
            <span>SIEM Platform</span>
          </div>
        </div>

        <nav className="sidebar-nav">
          <div className="nav-section">
            <span className="nav-label">MONITORING</span>
            <button
              className={`nav-item ${activePage === 'dashboard' ? 'active' : ''}`}
              onClick={() => setActivePage('dashboard')}
            >
              <span className="nav-icon">⌂</span> Dashboard
            </button>
            <button
              className={`nav-item ${activePage === 'logs' ? 'active' : ''}`}
              onClick={() => setActivePage('logs')}
            >
              <span className="nav-icon">≡</span> Live Logs
            </button>
            <button
              className={`nav-item ${activePage === 'alerts' ? 'active' : ''}`}
              onClick={() => setActivePage('alerts')}
            >
              <span className="nav-icon">!</span> Alerts
            </button>
          </div>
          <div className="nav-section">
            <span className="nav-label">ASSETS</span>
            <button
              className={`nav-item ${activePage === 'agents' ? 'active' : ''}`}
              onClick={() => setActivePage('agents')}
            >
              <span className="nav-icon">▣</span> Agents
            </button>
            <button
              className={`nav-item ${activePage === 'configuration' ? 'active' : ''}`}
              onClick={() => setActivePage('configuration')}
            >
              <span className="nav-icon">◈</span> Configuration
            </button>
          </div>
        </nav>

        <div className="sidebar-footer">
          <div className="user-card">
            <div className="user-avatar">{userRole === 'admin' ? 'AD' : 'AN'}</div>
            <div className="user-info">
              <strong>{currentUser?.username || 'User'}</strong>
              <span className="user-role-label">Role: {userRole.toUpperCase()}</span>
            </div>
          </div>
          <button
            className="logout-button"
            onClick={() => {
              localStorage.removeItem('token')
              setCurrentUser(null)
              setUserRole('analyst')
              setSelectedItem(null)
              setIsAuthenticated(false)
            }}
          >
            Logout
          </button>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div>
            <h2>{activePage.toUpperCase()}</h2>
            <p>Centralized Security Information and Event Management</p>
          </div>
          <div className="system-status">
            <span className="status-dot"></span> System Online
          </div>
        </header>

        <main className="dashboard-main">
          {activePage === 'dashboard' && (
            <>
              {error && <div className="status-banner error-banner">{error}</div>}
              {!data && !error && (
                <div className="logs-panel logs-empty">Loading dashboard metrics...</div>
              )}
              {data && (
                <>
                  <section className="stats-grid">
                    <div className="card"><span>Total Agents</span><strong>{data.agents?.total || 0}</strong></div>
                    <div className="card"><span>Online Agents</span><strong>{data.agents?.online || 0}</strong></div>
                    <div className="card"><span>Offline Agents</span><strong>{data.agents?.offline || 0}</strong></div>
                    <div className="card"><span>Total Logs</span><strong>{data.logs?.total || 0}</strong></div>
                    <div className="card"><span>Error Logs</span><strong>{data.logs?.error || 0}</strong></div>
                    <div className="card"><span>Warning Logs</span><strong>{data.logs?.warning || 0}</strong></div>
                    <div className="card"><span>Information Logs</span><strong>{data.logs?.information || 0}</strong></div>
                  </section>

                  <div className="charts-grid">
                    <div className="panel chart-panel">
                      <h3 className="chart-title">Log Severity Distribution</h3>
                      {analytics.severity_distribution?.length > 0 ? (
                        <ResponsiveContainer width="100%" height={300}>
                          <PieChart>
                            <Pie
                              data={analytics.severity_distribution}
                              cx="50%"
                              cy="50%"
                              outerRadius={85}
                              dataKey="value"
                              label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
                            >
                              {analytics.severity_distribution.map((entry, index) => (
                                <Cell
                                  key={`cell-${index}`}
                                  fill={SEVERITY_COLOR_MAP[entry.name] || '#3b82f6'}
                                />
                              ))}
                            </Pie>
                            <Tooltip />
                            <Legend verticalAlign="bottom" height={36} />
                          </PieChart>
                        </ResponsiveContainer>
                      ) : (
                        <p className="chart-empty-text">No data available</p>
                      )}
                    </div>

                    <div className="panel chart-panel">
                      <h3 className="chart-title">Top Event Sources</h3>
                      {analytics.top_sources?.length > 0 ? (
                        <ResponsiveContainer width="100%" height={300}>
                          <BarChart data={analytics.top_sources}>
                            <XAxis dataKey="source" stroke="#a0aec0" />
                            <YAxis stroke="#a0aec0" allowDecimals={false} />
                            <Tooltip />
                            <Bar dataKey="events" fill="#3b82f6" radius={[4, 4, 0, 0]} barSize={40} />
                          </BarChart>
                        </ResponsiveContainer>
                      ) : (
                        <p className="chart-empty-text">No data available</p>
                      )}
                    </div>
                  </div>
                </>
              )}
            </>
          )}

          {activePage === 'logs' && (
            <section className="logs-page">
              <div className="page-header logs-header-flex">
                <div>
                  <h2>Live Logs</h2>
                  <p>Click any event row to inspect full message, Event ID, and endpoint details</p>
                </div>
                <div className="header-actions">
                  <button className="btn-refresh" onClick={fetchLogs}>Refresh</button>
                  <button className="btn-export-csv" onClick={() => exportToCSV(logs)}>Export CSV</button>
                </div>
              </div>

              <div className="logs-toolbar">
                <input
                  type="text"
                  placeholder="Search logs..."
                  className="logs-search"
                  value={logSearch}
                  onChange={(e) => setLogSearch(e.target.value)}
                />
                <select className="logs-filter" value={logLevel} onChange={(e) => setLogLevel(e.target.value)}>
                  <option value="all">All Levels</option>
                  <option value="Information">Information</option>
                  <option value="Warning">Warning</option>
                  <option value="Error">Error</option>
                </select>
                <select className="logs-filter" value={logSource} onChange={(e) => setLogSource(e.target.value)}>
                  <option value="all">All Sources</option>
                  <option value="Windows">Windows</option>
                  <option value="Linux">Linux</option>
                  <option value="Network">Network</option>
                  <option value="FIM Engine">FIM Engine</option>
                  <option value="FIM_INTEGRITY">FIM_INTEGRITY</option>
                </select>
              </div>

              <div className="logs-panel">
                <div className="logs-table">
                  <div className="logs-table-header logs-grid">
                    <span>Timestamp</span>
                    <span>Level</span>
                    <span>Source</span>
                    <span>Event</span>
                    <span>Agent</span>
                  </div>
                  {logsLoading ? (
                    <div className="logs-empty"><strong>Loading...</strong></div>
                  ) : logs.length === 0 ? (
                    <div className="logs-empty">No logs match your filters.</div>
                  ) : (
                    logs.map((log, idx) => {
                      const ag = getAgentLabel(log.agent_id)
                      return (
                        <div
                          className="logs-table-row logs-grid clickable"
                          key={log._id || idx}
                          onClick={() => setSelectedItem({ type: 'log', data: log })}
                        >
                          <span className="cell-stack">
                            <span className="log-timestamp">{formatPST(log.timestamp)}</span>
                            <span className="cell-sub">{timeAgo(log.timestamp)}</span>
                          </span>
                          <span>
                            <strong className={`level-badge level-${(log.level || 'info').toLowerCase()}`}>
                              {log.level || 'Info'}
                            </strong>
                          </span>
                          <span className="log-source" title={log.source}>{log.source}</span>
                          <span className="log-event">
                            <strong>{log.log_name || log.source}</strong>
                            <small>{log.message}</small>
                          </span>
                          <span className="cell-stack">
                            <span className="log-agent" style={{ color: '#e2e8f0' }} title={ag.name}>
                              {ag.name}
                            </span>
                            {ag.sub && <span className="cell-sub">{ag.sub}</span>}
                          </span>
                        </div>
                      )
                    })
                  )}
                </div>
              </div>
            </section>
          )}

          {activePage === 'alerts' && (
            <div className="content-area">
              <div className="page-header">
                <div>
                  <h2>Security Alerts</h2>
                  <p>Click any alert card to view complete details and raw payload</p>
                </div>
                <button className="btn-refresh" onClick={fetchAlerts}>Refresh</button>
              </div>
              <div className="alerts-container">
                {alerts.length === 0 ? (
                  <div className="logs-panel logs-empty">No security alerts triggered.</div>
                ) : (
                  alerts.map((alert, idx) => {
                    const isHigh = ['Error', 'Critical', 'High', 'ERROR', 'CRITICAL'].includes(
                      alert.severity || alert.level
                    )
                    const ag = getAgentLabel(alert.agent_id)
                    return (
                      <div
                        key={alert._id || idx}
                        className={`card alert-card ${isHigh ? 'high-severity' : 'medium-severity'} ${
                          alert.acknowledged ? 'is-resolved' : ''
                        }`}
                        onClick={() => setSelectedItem({ type: 'alert', data: alert })}
                      >
                        <div className="alert-header">
                          <div className="alert-tags">
                            <span className={`severity-tag ${isHigh ? 'high' : 'medium'}`}>
                              {alert.severity || alert.level || 'Warning'}
                            </span>
                            <span className="badge">{alert.source || 'FIM'}</span>
                            <span className="badge">{ag.name}</span>
                            {alert.acknowledged && <span className="status-resolved">✓ Resolved</span>}
                          </div>
                          <span className="alert-time">
                            {formatPST(alert.timestamp)} ({timeAgo(alert.timestamp)})
                          </span>
                        </div>
                        <h4 className="alert-title-text">{alert.title || alert.log_name}</h4>
                        <p className="alert-msg-text">{alert.message}</p>
                      </div>
                    )
                  })
                )}
              </div>
            </div>
          )}

          {activePage === 'agents' && (
            <section className="logs-page">
              <div className="page-header">
                <div>
                  <h2>Monitored Agents</h2>
                  <p>Click any agent row to inspect full Agent ID, OS version, and heartbeat details</p>
                </div>
                <button className="btn-refresh" onClick={fetchAgents}>Refresh</button>
              </div>
              <div className="logs-panel">
                <div className="logs-table">
                  <div className="logs-table-header agents-table-grid">
                    <span>Agent ID</span>
                    <span>Hostname</span>
                    <span>IP Address</span>
                    <span>OS</span>
                    <span>Status</span>
                    <span>Last Heartbeat</span>
                  </div>
                  {agents.length === 0 ? (
                    <div className="logs-empty">No agents registered yet.</div>
                  ) : (
                    agents.map((ag, idx) => {
                      const isOnline = (ag.status || '').toLowerCase() === 'online'
                      return (
                        <div
                          className="logs-table-row agents-table-grid clickable"
                          key={ag._id || idx}
                          onClick={() => setSelectedItem({ type: 'agent', data: ag })}
                        >
                          <span className="log-agent" title={ag.agent_id}>
                            {ag.agent_id ? `${ag.agent_id.slice(0, 8)}...` : 'N/A'}
                          </span>
                          <span style={{ color: '#f8fafc', fontWeight: 600 }} title={ag.hostname}>
                            {ag.hostname || 'Unknown'}
                          </span>
                          <span className="log-agent">{ag.ip_address || 'N/A'}</span>
                          <span>{ag.os || 'Unknown'}</span>
                          <span>
                            <strong className={`level-badge level-${isOnline ? 'online' : 'offline'}`}>
                              {ag.status || 'unknown'}
                            </strong>
                          </span>
                          <span className="cell-stack">
                            <span className="log-timestamp">{formatPST(ag.last_heartbeat || ag.timestamp)}</span>
                            <span className="cell-sub">{timeAgo(ag.last_heartbeat || ag.timestamp)}</span>
                          </span>
                        </div>
                      )
                    })
                  )}
                </div>
              </div>
            </section>
          )}

          {activePage === 'configuration' && (
            <section className="logs-page">
              <div className="page-header">
                <div>
                  <h2>Configuration Integrity (FIM)</h2>
                  <p>Click any file row to inspect full path, agent, and SHA-256 baseline hash</p>
                </div>
                <button className="btn-refresh" onClick={fetchBaselines}>Refresh</button>
              </div>
              {statusNotice && <div className="status-banner">{statusNotice}</div>}
              <div className="logs-panel">
                <div className="logs-table">
                  <div className="logs-table-header baselines-table-grid">
                    <span>File Path</span>
                    <span>Version</span>
                    <span>SHA-256 Hash</span>
                    <span>Status</span>
                    <span>Timestamp</span>
                    <span>Action</span>
                  </div>
                  {baselines.length === 0 ? (
                    <div className="logs-empty">No FIM baselines reported yet.</div>
                  ) : (
                    baselines.map((base, idx) => {
                      const badge = getFimStatusBadge(base)
                      const filePath = base.file_path || base.filename || 'config.json'
                      const ag = getAgentLabel(base.agent_id)
                      return (
                        <div
                          className="logs-table-row baselines-table-grid clickable"
                          key={base._id || idx}
                          onClick={() => setSelectedItem({ type: 'fim', data: base })}
                        >
                          <span className="cell-stack">
                            <strong
                              style={{
                                color: '#f1f5f9',
                                overflow: 'hidden',
                                textOverflow: 'ellipsis',
                                whiteSpace: 'nowrap',
                              }}
                              title={filePath}
                            >
                              {filePath}
                            </strong>
                            <span className="cell-sub">Agent: {ag.name}</span>
                          </span>
                          <span><strong className="badge">v{base.version || '1'}</strong></span>
                          <span className="log-agent" title={base.hash}>
                            {base.hash ? `${base.hash.slice(0, 14)}...` : 'N/A'}
                          </span>
                          <span>
                            <strong className={`level-badge level-${badge.cls}`}>
                              {badge.label}
                            </strong>
                          </span>
                          <span className="cell-stack">
                            <span className="log-timestamp">{formatPST(base.updated_at || base.timestamp)}</span>
                            <span className="cell-sub">{timeAgo(base.updated_at || base.timestamp)}</span>
                          </span>
                          <span>
                            {badge.isDrifted && userRole === 'admin' ? (
                              <button
                                className="btn-resolve"
                                onClick={(e) => handleRestore(e, base.agent_id, filePath)}
                              >
                                Restore
                              </button>
                            ) : (
                              <span>—</span>
                            )}
                          </span>
                        </div>
                      )
                    })
                  )}
                </div>
              </div>
            </section>
          )}
        </main>
      </div>

      {/* Click-to-View Detail Modal */}
      {selectedItem && (
        <div className="modal-overlay" onClick={() => setSelectedItem(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>
                {selectedItem.type === 'log' && 'Log Event Details'}
                {selectedItem.type === 'alert' && 'Security Alert Details'}
                {selectedItem.type === 'agent' && 'Agent Details'}
                {selectedItem.type === 'fim' && 'FIM Baseline Details'}
              </h3>
              <button className="modal-close" onClick={() => setSelectedItem(null)}>×</button>
            </div>
            <div className="modal-body">
              <div className="detail-grid">
                <div className="detail-field">
                  <label>Agent</label>
                  <span>
                    {getAgentLabel(selectedItem.data.agent_id).name} ({selectedItem.data.agent_id || 'N/A'})
                  </span>
                </div>
                <div className="detail-field">
                  <label>Timestamp (PKT)</label>
                  <span>
                    {formatPST(
                      selectedItem.data.last_heartbeat ||
                        selectedItem.data.updated_at ||
                        selectedItem.data.timestamp
                    )}{' '}
                    ({timeAgo(
                      selectedItem.data.last_heartbeat ||
                        selectedItem.data.updated_at ||
                        selectedItem.data.timestamp
                    )})
                  </span>
                </div>
                {selectedItem.data.event_id !== undefined && (
                  <div className="detail-field">
                    <label>Event ID</label>
                    <span>{selectedItem.data.event_id}</span>
                  </div>
                )}
                {(selectedItem.data.level || selectedItem.data.severity || selectedItem.data.status) && (
                  <div className="detail-field">
                    <label>Level / Status</label>
                    <span>
                      {selectedItem.data.severity || selectedItem.data.level || selectedItem.data.status}
                    </span>
                  </div>
                )}
                {selectedItem.data.source && (
                  <div className="detail-field">
                    <label>Source</label>
                    <span>{selectedItem.data.source}</span>
                  </div>
                )}
                {selectedItem.data.ip_address && (
                  <div className="detail-field">
                    <label>IP Address</label>
                    <span>{selectedItem.data.ip_address}</span>
                  </div>
                )}
                {selectedItem.data.os && (
                  <div className="detail-field">
                    <label>Operating System</label>
                    <span>{selectedItem.data.os}</span>
                  </div>
                )}
                {selectedItem.data.file_path && (
                  <div className="detail-field">
                    <label>File Path</label>
                    <span>{selectedItem.data.file_path}</span>
                  </div>
                )}
                {selectedItem.data.hash && (
                  <div className="detail-field">
                    <label>Current SHA-256</label>
                    <span>{selectedItem.data.hash}</span>
                  </div>
                )}
                {selectedItem.data.baseline_hash && (
                  <div className="detail-field">
                    <label>Baseline SHA-256</label>
                    <span>{selectedItem.data.baseline_hash}</span>
                  </div>
                )}
              </div>

              {selectedItem.data.message && (
                <div>
                  <span className="detail-section-label">Full Message</span>
                  <div className="detail-message-box">{selectedItem.data.message}</div>
                </div>
              )}

              <div>
                <span className="detail-section-label">Raw Record (JSON)</span>
                <pre className="raw-json">{JSON.stringify(selectedItem.data, null, 2)}</pre>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}

export default App