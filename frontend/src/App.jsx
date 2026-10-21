import React, { useState, useEffect } from 'react'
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

const API_URL = 'http://127.0.0.1:8000'

// Exact Color Mapping for Severity Pie Chart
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

// Universal PST Formatter - Fixes Double Timezone Offset Bug
const formatPST = (dateString) => {
  if (!dateString) return 'N/A'
  try {
    let rawStr = String(dateString).trim()
    
    // Ensure strict UTC parsing
    let dt
    if (!rawStr.endsWith('Z') && !rawStr.includes('+')) {
      dt = new Date(rawStr + 'Z')
    } else {
      dt = new Date(rawStr)
    }

    if (isNaN(dt.getTime())) {
      return new Date(dateString).toLocaleString()
    }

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
  } catch (e) {
    return String(dateString)
  }
}

function App() {
  const [isAuthenticated, setIsAuthenticated] = useState(false)
  const [authChecking, setAuthChecking] = useState(true)
  const [userRole, setUserRole] = useState('analyst')
  const [currentUser, setCurrentUser] = useState(null)

  const [data, setData] = useState(null)
  const [error, setError] = useState(null)
  const [activePage, setActivePage] = useState('dashboard')

  const [logs, setLogs] = useState([])
  const [logsLoading, setLogsLoading] = useState(false)
  const [logSearch, setLogSearch] = useState('')
  const [logLevel, setLogLevel] = useState('all')
  const [logSource, setLogSource] = useState('all')

  const [alerts, setAlerts] = useState([])
  const [agents, setAgents] = useState([])
  const [baselines, setBaselines] = useState([])

  const [analytics, setAnalytics] = useState({
    total_logs: 0,
    severity_distribution: [],
    top_sources: [],
  })

  const exportToCSV = (dataList, filename = 'sentinelcm_export.csv') => {
    if (!dataList || dataList.length === 0) return
    const headers = Object.keys(dataList[0]).filter((key) => key !== '_id')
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
  }

  const apiFetch = async (url, options = {}) => {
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
  }

  useEffect(() => {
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
          setIsAuthenticated(false)
        }
      })
      .catch(() => setIsAuthenticated(false))
      .finally(() => setAuthChecking(false))
  }, [])

  // WebSocket Integration with Strict Chronological Sort
  useEffect(() => {
    if (!isAuthenticated) return
    const socket = new WebSocket('ws://127.0.0.1:8000/ws/events')

    socket.onmessage = (event) => {
      try {
        const payload = JSON.parse(event.data)
        if (payload.event_type === 'NEW_LOG') {
          setLogs((prev) => {
            const updated = [payload.data, ...prev]
            return updated.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp))
          })
        } else if (payload.event_type === 'NEW_ALERT') {
          setAlerts((prev) => [payload.data, ...prev])
        }
      } catch (err) {
        console.error(err)
      }
    }
    return () => socket.close()
  }, [isAuthenticated])

  useEffect(() => {
    if (isAuthenticated && activePage === 'dashboard') {
      Promise.all([
        apiFetch(`${API_URL}/dashboard/summary`),
        apiFetch(`${API_URL}/analytics/summary`),
      ])
        .then(async ([sumRes, anaRes]) => {
          if (sumRes.ok) setData(await sumRes.json())
          if (anaRes.ok) setAnalytics(await anaRes.json())
        })
        .catch((err) => setError(err.message))
    }
  }, [isAuthenticated, activePage])

  useEffect(() => {
    if (!isAuthenticated || activePage !== 'logs') return
    const fetchLogs = async () => {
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
          // Ensure REST API results are always strictly sorted descending
          const sorted = [...rawLogs].sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp))
          setLogs(sorted)
        }
      } catch (e) {
        console.error(e)
      } finally {
        setLogsLoading(false)
      }
    }
    fetchLogs()
  }, [isAuthenticated, activePage, logSearch, logLevel, logSource])

  useEffect(() => {
    if (!isAuthenticated || activePage !== 'alerts') return
    apiFetch(`${API_URL}/alerts/`).then(async (res) => {
      if (res.ok) {
        const result = await res.json()
        setAlerts(result.alerts || result || [])
      }
    })
  }, [isAuthenticated, activePage])

  useEffect(() => {
    if (!isAuthenticated || activePage !== 'agents') return
    const fetchAgents = () => {
      apiFetch(`${API_URL}/agents/`).then(async (res) => {
        if (res.ok) {
          const result = await res.json()
          setAgents(result.agents || result || [])
        }
      })
    }
    fetchAgents()
    const timer = setInterval(fetchAgents, 4000)
    return () => clearInterval(timer)
  }, [isAuthenticated, activePage])

  useEffect(() => {
    if (!isAuthenticated || activePage !== 'configuration') return
    const fetchBaselines = () => {
      apiFetch(`${API_URL}/fim/baselines`).then(async (res) => {
        if (res.ok) {
          const result = await res.json()
          setBaselines(result.baselines || result || [])
        }
      })
    }
    fetchBaselines()
    const timer = setInterval(fetchBaselines, 3000)
    return () => clearInterval(timer)
  }, [isAuthenticated, activePage])

  if (authChecking) return <div className="loading"><h2>SentinelCM</h2><p>Checking session...</p></div>
  if (!isAuthenticated) return <Login onLogin={() => setIsAuthenticated(true)} />

  return (
    <div className="app-layout">
      <aside className="sidebar">
        <div className="sidebar-brand">
          <div className="brand-icon">SC</div>
          <div><h1>SentinelCM</h1><span>SIEM Platform</span></div>
        </div>

        <nav className="sidebar-nav">
          <div className="nav-section">
            <span className="nav-label">MONITORING</span>
            <button className={`nav-item ${activePage === 'dashboard' ? 'active' : ''}`} onClick={() => setActivePage('dashboard')}>
              <span className="nav-icon">⌂</span> Dashboard
            </button>
            <button className={`nav-item ${activePage === 'logs' ? 'active' : ''}`} onClick={() => setActivePage('logs')}>
              <span className="nav-icon">≡</span> Live Logs
            </button>
            <button className={`nav-item ${activePage === 'alerts' ? 'active' : ''}`} onClick={() => setActivePage('alerts')}>
              <span className="nav-icon">!</span> Alerts
            </button>
          </div>
          <div className="nav-section">
            <span className="nav-label">ASSETS</span>
            <button className={`nav-item ${activePage === 'agents' ? 'active' : ''}`} onClick={() => setActivePage('agents')}>
              <span className="nav-icon">▣</span> Agents
            </button>
            <button className={`nav-item ${activePage === 'configuration' ? 'active' : ''}`} onClick={() => setActivePage('configuration')}>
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
          <button className="logout-button" onClick={() => { localStorage.removeItem('token'); setIsAuthenticated(false); }}>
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
          <div className="system-status"><span className="status-dot"></span> System Online</div>
        </header>

        <main className="dashboard-main">
          {activePage === 'dashboard' && data && (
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
                  {analytics.severity_distribution && analytics.severity_distribution.length > 0 ? (
                    <ResponsiveContainer width="100%" height={300}>
                      <PieChart>
                        <Pie
                          data={analytics.severity_distribution}
                          cx="50%" cy="50%" outerRadius={85} dataKey="value"
                          label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
                        >
                          {analytics.severity_distribution.map((entry, index) => (
                            <Cell key={`cell-${index}`} fill={SEVERITY_COLOR_MAP[entry.name] || '#3b82f6'} />
                          ))}
                        </Pie>
                        <Tooltip />
                        <Legend verticalAlign="bottom" height={36} />
                      </PieChart>
                    </ResponsiveContainer>
                  ) : <p className="chart-empty-text">No data available</p>}
                </div>

                <div className="panel chart-panel">
                  <h3 className="chart-title">Top Event Sources</h3>
                  {analytics.top_sources && analytics.top_sources.length > 0 ? (
                    <ResponsiveContainer width="100%" height={300}>
                      <BarChart data={analytics.top_sources}>
                        <XAxis dataKey="source" stroke="#a0aec0" />
                        <YAxis stroke="#a0aec0" allowDecimals={false} />
                        <Tooltip />
                        <Bar dataKey="events" fill="#3b82f6" radius={[4, 4, 0, 0]} barSize={40} />
                      </BarChart>
                    </ResponsiveContainer>
                  ) : <p className="chart-empty-text">No data available</p>}
                </div>
              </div>
            </>
          )}

          {activePage === 'logs' && (
            <section className="logs-page">
              <div className="page-header logs-header-flex">
                <div><h2>Live Logs</h2><p>Centralized security events collected from monitored agents</p></div>
                <button className="btn-export-csv" onClick={() => exportToCSV(logs)}>Export CSV</button>
              </div>
              <div className="logs-toolbar">
                <input type="text" placeholder="Search logs..." className="logs-search" value={logSearch} onChange={(e) => setLogSearch(e.target.value)} />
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
                </select>
              </div>
              <div className="logs-panel">
                <div className="logs-table">
                  <div className="logs-table-header"><span>Timestamp</span><span>Level</span><span>Source</span><span>Event</span><span>Agent</span></div>
                  {logsLoading ? <div className="logs-empty"><strong>Loading...</strong></div> : logs.map((log, idx) => (
                    <div className="logs-table-row" key={log._id || idx}>
                      <span className="log-timestamp">{formatPST(log.timestamp)}</span>
                      <span><strong className={`level-badge level-${(log.level || 'info').toLowerCase()}`}>{log.level}</strong></span>
                      <span className="log-source">{log.source}</span>
                      <span className="log-event"><strong>{log.log_name || log.source}</strong><small title={log.message}>{log.message}</small></span>
                      <span className="log-agent">{log.agent_id ? `${log.agent_id.slice(0, 8)}...` : 'N/A'}</span>
                    </div>
                  ))}
                </div>
              </div>
            </section>
          )}

          {activePage === 'alerts' && (
            <div className="content-area">
              <div className="page-header"><h2>Security Alerts</h2></div>
              <div className="alerts-container">
                {alerts.map((alert, idx) => {
                  const isHigh = ['Error', 'Critical', 'High', 'ERROR', 'CRITICAL'].includes(alert.severity || alert.level)
                  return (
                    <div key={alert._id || idx} className={`card alert-card ${isHigh ? 'high-severity' : 'medium-severity'} ${alert.acknowledged ? 'is-resolved' : ''}`}>
                      <div className="alert-header">
                        <div className="alert-tags">
                          <span className={`severity-tag ${isHigh ? 'high' : 'medium'}`}>{alert.severity || alert.level || 'Warning'}</span>
                          <span className="badge">{alert.source || 'FIM'}</span>
                          {alert.acknowledged && <span className="status-resolved">✓ Resolved</span>}
                        </div>
                        <span className="alert-time">{formatPST(alert.timestamp)}</span>
                      </div>
                      <h4 className="alert-title-text">{alert.title || alert.log_name}</h4>
                      <p className="alert-msg-text">{alert.message}</p>
                    </div>
                  )
                })}
              </div>
            </div>
          )}

          {activePage === 'agents' && (
            <section className="logs-page">
              <div className="page-header"><h2>Monitored Agents</h2></div>
              <div className="logs-panel">
                <div className="logs-table">
                  <div className="logs-table-header agents-table-grid">
                    <span>Agent ID</span><span>Hostname</span><span>IP Address</span><span>OS</span><span>Status</span><span>Last Heartbeat</span>
                  </div>
                  <div className="logs-table-body">
                    {agents.map((ag, idx) => (
                      <div className="logs-table-row agents-table-grid" key={ag._id || idx}>
                        <span className="log-agent">{ag.agent_id ? `${ag.agent_id.slice(0, 8)}...` : 'N/A'}</span>
                        <span><strong>{ag.hostname || 'Unknown'}</strong></span>
                        <span>{ag.ip_address || '127.0.0.1'}</span>
                        <span>{ag.os || 'Windows'}</span>
                        <span><strong className={`level-badge level-${ag.status === 'online' ? 'information' : 'error'}`}>{ag.status || 'online'}</strong></span>
                        <span className="log-timestamp">{formatPST(ag.last_heartbeat || ag.timestamp)}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </section>
          )}

          {activePage === 'configuration' && (
            <section className="logs-page">
              <div className="page-header"><h2>Configuration Integrity (FIM)</h2></div>
              <div className="logs-panel">
                <div className="logs-table">
                  <div className="logs-table-header baselines-table-grid">
                    <span>File Path</span><span>Version</span><span>SHA-256 Hash</span><span>Status</span><span>Timestamp</span><span>Action</span>
                  </div>
                  <div className="logs-table-body">
                    {baselines.map((base, idx) => {
                      const isDrifted = base.drift === true || base.status === 'Drift Detected'
                      const filePath = base.file_path || base.filename || 'config.json'
                      return (
                        <div className="logs-table-row baselines-table-grid align-center" key={base._id || idx}>
                          <span><strong>{filePath}</strong></span>
                          <span><strong className="badge">v{base.version || '1'}</strong></span>
                          <span className="log-agent">{base.hash ? `${base.hash.slice(0, 14)}...` : 'N/A'}</span>
                          <span><strong className={`level-badge level-${isDrifted ? 'error' : 'information'}`}>{isDrifted ? 'Drift Detected' : 'In Sync'}</strong></span>
                          <span className="log-timestamp">{formatPST(base.updated_at || base.timestamp)}</span>
                          <span>
                            {isDrifted && userRole === 'admin' ? (
                              <button className="btn-resolve" onClick={() => apiFetch(`${API_URL}/fim/restore`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ agent_id: base.agent_id, file_path: filePath }) })}>Restore</button>
                            ) : <span>—</span>}
                          </span>
                        </div>
                      )
                    })}
                  </div>
                </div>
              </div>
            </section>
          )}
        </main>
      </div>
    </div>
  )
}

export default App