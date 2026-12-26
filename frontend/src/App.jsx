import React, { useState, useEffect, useMemo, useCallback, useRef } from 'react'
import './App.css'
import Login from './login.jsx'
import { ThreatScoreBadge } from './components/ThreatScoreBadge.jsx'
import IncidentSummaryModal from './components/IncidentSummaryModal.jsx'
import DashboardView from './components/DashboardView.jsx'
import CustomDashboardsView from './components/CustomDashboardsView.jsx'
import SaveDashboardModal from './components/SaveDashboardModal.jsx'

const API_URL = `http://${window.location.hostname}:8000`
const WS_URL = `ws://${window.location.hostname}:8000/ws/events`
const MAILPIT_URL = `http://${window.location.hostname}:8025`

const LOG_RANGE_MS_MAP = {
  '15m': 900000,
  '1h': 3600000,
  '6h': 21600000,
  '24h': 86400000,
  '7d': 604800000,
  '30d': 2592000000,
}

const KNOWN_LOG_LEVELS = ['all', 'Information', 'Warning', 'Error', 'Critical']
const KNOWN_LOG_SOURCES = ['all', 'Windows', 'Linux', 'Network', 'FIM Engine', 'FIM_INTEGRITY']

const INITIAL_RULE_FORM = {
  name: '',
  description: '',
  severity: 'High',
  match_source: '',
  match_level: '',
  match_event_id: '',
  keyword: '',
  threshold: 3,
  window_seconds: 60,
  cooldown_seconds: 60,
  group_by_agent: true,
  mitre_id: '',
  mitre_tactic: '',
  enabled: true,
}

const parseUTC = (dateString) => {
  if (!dateString) return null
  const rawStr = String(dateString).trim().replace(' ', 'T')
  const hasOffset = /Z$/i.test(rawStr) || /[+-]\d{2}:?\d{2}$/.test(rawStr)
  const dt = new Date(hasOffset ? rawStr : `${rawStr}Z`)
  return isNaN(dt.getTime()) ? new Date(dateString) : dt
}

const isoToLocalInput = (dateString) => {
  const dt = parseUTC(dateString)
  if (!dt || isNaN(dt.getTime())) return ''
  const pad = (n) => String(n).padStart(2, '0')
  return `${dt.getFullYear()}-${pad(dt.getMonth() + 1)}-${pad(dt.getDate())}T${pad(dt.getHours())}:${pad(dt.getMinutes())}`
}

const normalizeLogLevel = (lvl) => {
  if (!lvl || String(lvl).toLowerCase() === 'all') return 'all'
  const low = String(lvl).toLowerCase()
  if (low === 'info' || low === 'information') return 'Information'
  if (low === 'warning' || low === 'warn') return 'Warning'
  if (low === 'error' || low === 'err') return 'Error'
  if (low === 'critical' || low === 'crit') return 'Critical'
  return String(lvl)
}

const normalizeLogSource = (src) => {
  if (!src || String(src).toLowerCase() === 'all') return 'all'
  const match = KNOWN_LOG_SOURCES.find((k) => k.toLowerCase() === String(src).toLowerCase())
  return match || String(src)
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

const formatBytes = (bytes) => {
  const num = Number(bytes)
  if (!Number.isFinite(num) || num < 0) return 'N/A'
  if (num < 1024) return `${num} B`
  if (num < 1024 * 1024) return `${(num / 1024).toFixed(1)} KB`
  return `${(num / (1024 * 1024)).toFixed(2)} MB`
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

const extractErrorDetail = async (response) => {
  let detail = `Request failed (${response.status})`
  try {
    const errData = await response.json()
    if (errData?.detail) {
      detail = Array.isArray(errData.detail)
        ? errData.detail.map((d) => d.msg || String(d)).join(', ')
        : String(errData.detail)
    }
  } catch {
    // ignore JSON parse errors
  }
  return detail
}

// Neutralize spreadsheet formula injection (=, +, -, @, tab, CR)
const csvSafeCell = (value) => {
  const raw = value === undefined || value === null ? '' : String(value)
  const neutralized = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw
  return `"${neutralized.replace(/"/g, '""')}"`
}

const describeRuleConditions = (rule) => {
  const parts = []
  if (rule.match_source) parts.push(`source="${rule.match_source}"`)
  if (rule.match_level) parts.push(`level="${rule.match_level}"`)
  if (rule.match_event_id !== null && rule.match_event_id !== undefined && rule.match_event_id !== '') {
    parts.push(`event_id=${rule.match_event_id}`)
  }
  if (rule.keyword) parts.push(`keyword~[${rule.keyword}]`)
  return parts.length > 0 ? parts.join(' AND ') : 'Any event'
}

const matchesLiveLogFilters = (newLog, filters, agentsById) => {
  const {
    logSearch: s,
    logLevel: lvl,
    logSource: src,
    logAgent: agFilter,
    logEventId: evFilter,
    logRangePreset: preset,
    logStartTime: startStr,
    logEndTime: endStr,
  } = filters

  // 1. Respect active time window so live WS events do not pollute historical Custom Range queries
  const logDt = parseUTC(newLog.timestamp)
  if (preset === 'custom') {
    if (!logDt || isNaN(logDt.getTime())) return false
    if (startStr) {
      const startDt = new Date(startStr)
      if (!isNaN(startDt.getTime()) && logDt < startDt) return false
    }
    if (endStr) {
      const endDt = new Date(endStr)
      if (!isNaN(endDt.getTime()) && logDt > endDt) return false
    }
  } else if (preset !== 'all') {
    const span = LOG_RANGE_MS_MAP[preset]
    if (span && (!logDt || isNaN(logDt.getTime()) || logDt.getTime() < Date.now() - span)) {
      return false
    }
  }

  // 2. Dropdown filters
  if (lvl !== 'all' && !(newLog.level || '').toLowerCase().includes(lvl.toLowerCase())) return false
  if (src !== 'all' && !(newLog.source || '').toLowerCase().includes(src.toLowerCase())) return false
  if (agFilter !== 'all' && newLog.agent_id !== agFilter) return false
  if (evFilter.trim() && String(newLog.event_id ?? '') !== evFilter.trim()) return false

  // 3. Structured query token matcher
  if (s.trim()) {
    const tokens = s.match(/(?:[^\s"]+|"[^"]*")+/g) || []
    const hostname = (agentsById[newLog.agent_id]?.hostname || '').toLowerCase()
    const levelLow = String(newLog.level || '').toLowerCase()
    const sourceLow = String(newLog.source || '').toLowerCase()
    const agentLow = String(newLog.agent_id || '').toLowerCase()
    const eventStr = String(newLog.event_id ?? '')
    const hay = `${newLog.log_name || ''} ${newLog.message || ''} ${sourceLow} ${agentLow} ${hostname} ${eventStr}`.toLowerCase()

    for (const rawTok of tokens) {
      const colonIdx = rawTok.indexOf(':')
      if (colonIdx > 0 && !rawTok.startsWith('"')) {
        const key = rawTok.slice(0, colonIdx).toLowerCase()
        const val = rawTok.slice(colonIdx + 1).replace(/"/g, '').trim().toLowerCase()
        if (!val) continue
        if (key === 'level') {
          if (!levelLow.includes(val)) return false
        } else if (key === 'source') {
          if (!sourceLow.includes(val)) return false
        } else if (key === 'agent' || key === 'agent_id') {
          if (!agentLow.includes(val) && !hostname.includes(val)) return false
        } else if (key === 'event' || key === 'event_id') {
          if (eventStr !== val) return false
        } else if (!hay.includes(rawTok.replace(/"/g, '').toLowerCase())) {
          return false
        }
      } else if (!hay.includes(rawTok.replace(/"/g, '').toLowerCase())) {
        return false
      }
    }
  }

  return true
}

const AUDIT_GRID_STYLE = {
  display: 'grid',
  gridTemplateColumns: '175px 100px 180px 150px 95px 125px minmax(180px, 1fr)',
  gap: '12px',
  alignItems: 'center',
  minWidth: '960px',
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

  // Custom Dashboards integration state
  const [selectedCustomDashboardId, setSelectedCustomDashboardId] = useState(null)
  const [showSaveDashModal, setShowSaveDashModal] = useState(false)

  const [logs, setLogs] = useState([])
  const [logsLoading, setLogsLoading] = useState(false)
  const [logSearch, setLogSearch] = useState('')
  const [logLevel, setLogLevel] = useState('all')
  const [logSource, setLogSource] = useState('all')

  const [logAgent, setLogAgent] = useState('all')
  const [logEventId, setLogEventId] = useState('')
  const [logRangePreset, setLogRangePreset] = useState('all') // all | 15m | 1h | 6h | 24h | 7d | 30d | custom
  const [logStartTime, setLogStartTime] = useState('')
  const [logEndTime, setLogEndTime] = useState('')
  const [logLimit, setLogLimit] = useState(100)

  const [alerts, setAlerts] = useState([])
  const [openAlertsCount, setOpenAlertsCount] = useState(null)
  const [alertsNotice, setAlertsNotice] = useState('')
  const [alertsError, setAlertsError] = useState('')
  const [alertSearch, setAlertSearch] = useState('')
  const [alertStatusFilter, setAlertStatusFilter] = useState('all')
  const [alertSeverityFilter, setAlertSeverityFilter] = useState('all')
  const [alertAgentFilter, setAlertAgentFilter] = useState('all')

  const [agents, setAgents] = useState([])
  const [baselines, setBaselines] = useState([])
  const [selectedItem, setSelectedItem] = useState(null)
  const [summaryAlert, setSummaryAlert] = useState(null)

  // Correlation Rules state
  const [rules, setRules] = useState([])
  const [rulesEngine, setRulesEngine] = useState(null)
  const [rulesLoading, setRulesLoading] = useState(false)
  const [rulesNotice, setRulesNotice] = useState('')
  const [rulesError, setRulesError] = useState('')
  const [showRuleModal, setShowRuleModal] = useState(false)
  const [ruleForm, setRuleForm] = useState(INITIAL_RULE_FORM)
  const [ruleFormError, setRuleFormError] = useState('')
  const [ruleSubmitting, setRuleSubmitting] = useState(false)

  // System Operations (SMTP / Webhook / Log Archives) state
  const [opsNotif, setOpsNotif] = useState(null)
  const [opsScheduler, setOpsScheduler] = useState(null)
  const [opsArchives, setOpsArchives] = useState([])
  const [opsLoading, setOpsLoading] = useState(false)
  const [opsTesting, setOpsTesting] = useState(false)
  const [opsArchiving, setOpsArchiving] = useState(false)
  const [opsDownloading, setOpsDownloading] = useState('')
  const [opsNotice, setOpsNotice] = useState('')
  const [opsError, setOpsError] = useState('')
  const [archiveRetentionDays, setArchiveRetentionDays] = useState(7)
  const [archiveDeleteDb, setArchiveDeleteDb] = useState(false)

  // Security Audit Logs state (Admin-only)
  const [auditLogs, setAuditLogs] = useState([])
  const [auditLoading, setAuditLoading] = useState(false)
  const [auditError, setAuditError] = useState('')
  const [auditSearch, setAuditSearch] = useState('')
  const [auditActionFilter, setAuditActionFilter] = useState('all')
  const [auditStatusFilter, setAuditStatusFilter] = useState('all')

  const [analytics, setAnalytics] = useState({
    total_logs: 0,
    severity_distribution: [],
    top_sources: [],
    timeline_volume: [],
  })

  const customDashboardUser = useMemo(
    () => (currentUser ? { ...currentUser, role: userRole } : { username: '', role: userRole }),
    [currentUser, userRole]
  )

  const handleClearParentSelection = useCallback(() => {
    setSelectedCustomDashboardId(null)
  }, [])

  const handleSelectCustomDashboardLog = useCallback((log) => {
    setSelectedItem({ type: 'log', data: log })
  }, [])

  const handleOpenDashboardInLogs = useCallback((dash) => {
    if (!dash) return
    setLogSearch(dash.search || '')
    setLogLevel(normalizeLogLevel(dash.level))
    setLogSource(normalizeLogSource(dash.source))
    setLogAgent(dash.agent_id && dash.agent_id !== 'all' ? dash.agent_id : 'all')
    setLogEventId(
      dash.event_id !== null && dash.event_id !== undefined ? String(dash.event_id) : ''
    )

    if (dash.time_mode === 'fixed' && (dash.start_time || dash.end_time)) {
      setLogRangePreset('custom')
      setLogStartTime(isoToLocalInput(dash.start_time))
      setLogEndTime(isoToLocalInput(dash.end_time))
    } else {
      const rng = dash.relative_range || '24h'
      const allowed = ['all', ...Object.keys(LOG_RANGE_MS_MAP)]
      setLogRangePreset(allowed.includes(rng) ? rng : '24h')
      setLogStartTime('')
      setLogEndTime('')
    }

    const lim = Number(dash.log_limit) || 100
    if (lim <= 100) setLogLimit(100)
    else if (lim <= 250) setLogLimit(250)
    else if (lim <= 500) setLogLimit(500)
    else setLogLimit(1000)

    setActivePage('logs')
  }, [])

  const handleDashboardSavedFromLogs = useCallback((saved) => {
    setShowSaveDashModal(false)
    if (saved?.id) {
      setSelectedCustomDashboardId(saved.id)
    }
    setActivePage('custom-dashboards')
  }, [])

  const agentsMap = useMemo(() => {
    const map = {}
    for (const ag of agents) {
      if (ag.agent_id) map[ag.agent_id] = ag
    }
    return map
  }, [agents])

  // Keep latest filter values and agents map available inside the persistent WebSocket handler
  const filtersRef = useRef({
    logSearch: '',
    logLevel: 'all',
    logSource: 'all',
    logAgent: 'all',
    logEventId: '',
    logRangePreset: 'all',
    logStartTime: '',
    logEndTime: '',
    logLimit: 100,
  })
  const agentsMapRef = useRef({})

  useEffect(() => {
    filtersRef.current = {
      logSearch,
      logLevel,
      logSource,
      logAgent,
      logEventId,
      logRangePreset,
      logStartTime,
      logEndTime,
      logLimit,
    }
  }, [logSearch, logLevel, logSource, logAgent, logEventId, logRangePreset, logStartTime, logEndTime, logLimit])

  useEffect(() => {
    agentsMapRef.current = agentsMap
  }, [agentsMap])

  const enrichedSecurity = useMemo(() => {
    if (!data?.security) return null
    const top = Array.isArray(data.security.top_risk_agents)
      ? data.security.top_risk_agents.map((ag) => ({
          ...ag,
          score_breakdown: ag.score_breakdown || agentsMap[ag.agent_id]?.score_breakdown,
        }))
      : []
    return { ...data.security, top_risk_agents: top }
  }, [data, agentsMap])

  const filteredAlerts = useMemo(() => {
    const q = alertSearch.trim().toLowerCase()
    return alerts.filter((alert) => {
      if (alertStatusFilter === 'open' && alert.acknowledged) return false
      if (alertStatusFilter === 'resolved' && !alert.acknowledged) return false
      if (alertSeverityFilter !== 'all') {
        const sev = String(alert.severity || alert.level || '').toLowerCase()
        if (sev !== alertSeverityFilter.toLowerCase()) return false
      }
      if (alertAgentFilter !== 'all' && alert.agent_id !== alertAgentFilter) return false
      if (q) {
        const agentName = agentsMap[alert.agent_id]?.hostname || ''
        const hay = `${alert.title || ''} ${alert.log_name || ''} ${alert.message || ''} ${alert.source || ''} ${alert.mitre_id || ''} ${alert.mitre_tactic || ''} ${alert.rule_name || ''} ${alert.agent_id || ''} ${agentName}`.toLowerCase()
        if (!hay.includes(q)) return false
      }
      return true
    })
  }, [alerts, alertSearch, alertStatusFilter, alertSeverityFilter, alertAgentFilter, agentsMap])

  const hasActiveAlertFilters = Boolean(
    alertSearch.trim() ||
      alertStatusFilter !== 'all' ||
      alertSeverityFilter !== 'all' ||
      alertAgentFilter !== 'all'
  )

  const auditActionOptions = useMemo(() => {
    const set = new Set()
    for (const row of auditLogs) {
      if (row.action) set.add(row.action)
    }
    return Array.from(set).sort()
  }, [auditLogs])

  const filteredAuditLogs = useMemo(() => {
    const q = auditSearch.trim().toLowerCase()
    return auditLogs.filter((entry) => {
      if (auditActionFilter !== 'all' && entry.action !== auditActionFilter) return false
      if (auditStatusFilter !== 'all') {
        const st = String(entry.status || '').toUpperCase()
        if (st !== auditStatusFilter) return false
      }
      if (q) {
        const hay = `${entry.user || ''} ${entry.action || ''} ${entry.resource || ''} ${entry.details || ''} ${entry.ip_address || ''}`.toLowerCase()
        if (!hay.includes(q)) return false
      }
      return true
    })
  }, [auditLogs, auditSearch, auditActionFilter, auditStatusFilter])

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
      const values = headers.map((header) => csvSafeCell(row[header]))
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

  const apiFetch = useCallback(async (url, options = {}) => {
    const token = localStorage.getItem('token')
    const response = await fetch(url, {
      ...options,
      headers: {
        ...options.headers,
        Authorization: `Bearer ${token}`,
      },
    })

    if (response.status === 401) {
      localStorage.removeItem('token')
      setIsAuthenticated(false)
      throw new Error('Session expired.')
    }
    return response
  }, [])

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
      if (e.key === 'Escape') {
        if (summaryAlert) {
          setSummaryAlert(null)
          return
        }
        if (showSaveDashModal) {
          setShowSaveDashModal(false)
          return
        }
        setSelectedItem(null)
        setShowRuleModal(false)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [summaryAlert, showSaveDashModal])

  // Keep agents loaded globally so Logs / Alerts / FIM / Dashboard show real Hostnames & Threat Scores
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

  // Real-time WebSocket stream with token auth, exponential backoff reconnect, and filter matching
  useEffect(() => {
    if (!isAuthenticated) return
    let socket = null
    let reconnectTimer = null
    let cancelled = false
    let attempt = 0

    const connect = () => {
      if (cancelled) return
      const token = localStorage.getItem('token')
      if (!token) return

      const wsUrlWithAuth = `${WS_URL}?token=${encodeURIComponent(token)}`
      socket = new WebSocket(wsUrlWithAuth)

      socket.onopen = () => {
        attempt = 0
      }

      socket.onmessage = (event) => {
        try {
          const payload = JSON.parse(event.data)
          if (payload.event_type === 'NEW_LOG' && payload.data) {
            const newLog = payload.data
            const currentFilters = filtersRef.current
            if (!matchesLiveLogFilters(newLog, currentFilters, agentsMapRef.current)) return
            const maxRows = Math.max(100, Number(currentFilters.logLimit) || 100)
            setLogs((prev) => {
              if (newLog._id && prev.some((l) => l._id === newLog._id)) return prev
              return [newLog, ...prev]
                .sort((a, b) => (parseUTC(b.timestamp) || 0) - (parseUTC(a.timestamp) || 0))
                .slice(0, maxRows)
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

      socket.onclose = (ev) => {
        if (cancelled || ev.code === 1008) return // 1008 = Policy Violation (auth failed)
        const delay = Math.min(30000, 1000 * Math.pow(2, attempt))
        attempt += 1
        reconnectTimer = setTimeout(connect, delay)
      }

      socket.onerror = () => {
        if (socket && socket.readyState === WebSocket.OPEN) socket.close()
      }
    }

    connect()

    return () => {
      cancelled = true
      if (reconnectTimer) clearTimeout(reconnectTimer)
      if (socket && (socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CONNECTING)) {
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
      if (logAgent !== 'all') params.append('agent_id', logAgent)
      if (logEventId.trim()) params.append('event_id', logEventId.trim())
      params.append('limit', String(logLimit))

      if (logRangePreset === 'custom') {
        if (logStartTime) params.append('start_time', new Date(logStartTime).toISOString())
        if (logEndTime) params.append('end_time', new Date(logEndTime).toISOString())
      } else if (logRangePreset !== 'all') {
        const span = LOG_RANGE_MS_MAP[logRangePreset]
        if (span) {
          params.append('start_time', new Date(Date.now() - span).toISOString())
        }
      }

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
  }, [apiFetch, logSearch, logLevel, logSource, logAgent, logEventId, logRangePreset, logStartTime, logEndTime, logLimit])

  const fetchAlerts = useCallback(async () => {
    try {
      const res = await apiFetch(`${API_URL}/alerts/`)
      if (res.ok) {
        const result = await res.json()
        setAlerts(result.alerts || result || [])
        if (typeof result.open_count === 'number') {
          setOpenAlertsCount(result.open_count)
        }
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

  const fetchRules = useCallback(async () => {
    setRulesLoading(true)
    setRulesError('')
    try {
      const res = await apiFetch(`${API_URL}/rules/`)
      if (res.ok) {
        const result = await res.json()
        setRules(result.rules || [])
        setRulesEngine(result.engine || null)
      } else {
        setRulesError(await extractErrorDetail(res))
      }
    } catch (err) {
      setRulesError(err.message)
    } finally {
      setRulesLoading(false)
    }
  }, [apiFetch])

  const fetchOperations = useCallback(async () => {
    setOpsLoading(true)
    setOpsError('')
    try {
      const [notifRes, archRes] = await Promise.all([
        apiFetch(`${API_URL}/system/notifications/status`),
        apiFetch(`${API_URL}/system/archives`),
      ])

      if (notifRes.ok) {
        setOpsNotif(await notifRes.json())
      } else {
        setOpsError(await extractErrorDetail(notifRes))
      }

      if (archRes.ok) {
        const archData = await archRes.json()
        setOpsScheduler(archData.scheduler || null)
        setOpsArchives(archData.archives || [])
      } else {
        setOpsError(await extractErrorDetail(archRes))
      }
    } catch (err) {
      setOpsError(err.message)
    } finally {
      setOpsLoading(false)
    }
  }, [apiFetch])

  const fetchAuditLogs = useCallback(async () => {
    setAuditLoading(true)
    setAuditError('')
    try {
      const res = await apiFetch(`${API_URL}/audit/logs`)
      if (res.ok) {
        const result = await res.json()
        setAuditLogs(result.audit_logs || [])
      } else {
        setAuditError(await extractErrorDetail(res))
      }
    } catch (err) {
      setAuditError(err.message)
    } finally {
      setAuditLoading(false)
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
    if (!isAuthenticated || activePage !== 'rules') return
    fetchRules()
  }, [isAuthenticated, activePage, fetchRules])

  useEffect(() => {
    if (!isAuthenticated || activePage !== 'operations') return
    fetchOperations()
  }, [isAuthenticated, activePage, fetchOperations])

  useEffect(() => {
    if (!isAuthenticated || activePage !== 'audit') return
    if (userRole !== 'admin') {
      setActivePage('dashboard')
      return
    }
    fetchAuditLogs()
  }, [isAuthenticated, activePage, userRole, fetchAuditLogs])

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

  const handleAcknowledgeAlert = async (e, alert) => {
    e.stopPropagation()
    const alertId = alert?._id || alert?.id
    if (!alertId) return

    setAlertsNotice('')
    setAlertsError('')
    try {
      const res = await apiFetch(`${API_URL}/alerts/${encodeURIComponent(alertId)}/acknowledge`, {
        method: 'PATCH',
      })
      if (res.ok) {
        setAlertsNotice(`Alert acknowledged: "${alert.title || alert.log_name || alertId}"`)
        setAlerts((prev) =>
          prev.map((a) => (a._id === alertId ? { ...a, acknowledged: true } : a))
        )
        setSelectedItem((prev) =>
          prev?.type === 'alert' && prev.data?._id === alertId
            ? { ...prev, data: { ...prev.data, acknowledged: true } }
            : prev
        )
        fetchAlerts()
        fetchAgents()
      } else {
        setAlertsError(await extractErrorDetail(res))
      }
    } catch (err) {
      setAlertsError(err.message)
    }
  }

  const handleAcknowledgeAllAlerts = async () => {
    const confirmed = window.confirm(
      'Acknowledge ALL open security alerts across all endpoints? (Records stay in DB for audit.)'
    )
    if (!confirmed) return

    setAlertsNotice('')
    setAlertsError('')
    try {
      const res = await apiFetch(`${API_URL}/alerts/acknowledge-all`, {
        method: 'PATCH',
      })
      if (res.ok) {
        const result = await res.json()
        setAlertsNotice(`Acknowledged ${result.modified_count ?? 0} open alert(s).`)
        setAlerts((prev) => prev.map((a) => ({ ...a, acknowledged: true })))
        setOpenAlertsCount(0)
        setSelectedItem((prev) =>
          prev?.type === 'alert'
            ? { ...prev, data: { ...prev.data, acknowledged: true } }
            : prev
        )
        fetchAlerts()
        fetchAgents()
      } else {
        setAlertsError(await extractErrorDetail(res))
      }
    } catch (err) {
      setAlertsError(err.message)
    }
  }

  const handleCreateRule = async (e) => {
    e.preventDefault()
    setRuleFormError('')
    setRulesNotice('')

    if (ruleForm.name.trim().length < 3) {
      setRuleFormError('Rule name must be at least 3 characters.')
      return
    }

    const parsedEventId =
      String(ruleForm.match_event_id).trim() === ''
        ? null
        : parseInt(ruleForm.match_event_id, 10)
    if (parsedEventId !== null && isNaN(parsedEventId)) {
      setRuleFormError('Event ID must be a valid number.')
      return
    }

    const hasCondition =
      ruleForm.match_source.trim() ||
      ruleForm.match_level.trim() ||
      parsedEventId !== null ||
      ruleForm.keyword.trim()
    if (!hasCondition) {
      setRuleFormError('Enter at least one match condition (Source, Level, Event ID, or Keyword).')
      return
    }

    const payload = {
      name: ruleForm.name.trim(),
      description: ruleForm.description.trim(),
      severity: ruleForm.severity,
      enabled: Boolean(ruleForm.enabled),
      match_source: ruleForm.match_source.trim() || null,
      match_level: ruleForm.match_level.trim() || null,
      match_event_id: parsedEventId,
      keyword: ruleForm.keyword.trim() || null,
      threshold: Math.max(1, parseInt(ruleForm.threshold, 10) || 1),
      window_seconds: Math.max(1, parseInt(ruleForm.window_seconds, 10) || 60),
      cooldown_seconds: Math.max(0, parseInt(ruleForm.cooldown_seconds, 10) || 0),
      group_by_agent: Boolean(ruleForm.group_by_agent),
      mitre_id: ruleForm.mitre_id.trim() || null,
      mitre_tactic: ruleForm.mitre_tactic.trim() || null,
    }

    setRuleSubmitting(true)
    try {
      const res = await apiFetch(`${API_URL}/rules/`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      })
      if (res.ok) {
        const created = await res.json()
        setShowRuleModal(false)
        setRuleForm(INITIAL_RULE_FORM)
        setRulesNotice(`Rule created: "${created.name}"`)
        fetchRules()
      } else {
        setRuleFormError(await extractErrorDetail(res))
      }
    } catch (err) {
      setRuleFormError(err.message)
    } finally {
      setRuleSubmitting(false)
    }
  }

  const handleToggleRule = async (e, rule) => {
    e.stopPropagation()
    setRulesNotice('')
    setRulesError('')
    try {
      const res = await apiFetch(`${API_URL}/rules/${rule._id}/toggle`, {
        method: 'PATCH',
      })
      if (res.ok) {
        const updated = await res.json()
        setRulesNotice(`"${updated.name}" is now ${updated.enabled ? 'ENABLED' : 'DISABLED'}.`)
        fetchRules()
      } else {
        setRulesError(await extractErrorDetail(res))
      }
    } catch (err) {
      setRulesError(err.message)
    }
  }

  const handleDeleteRule = async (e, rule) => {
    e.stopPropagation()
    const warn = rule.is_builtin
      ? `Delete built-in rule "${rule.name}"? You can recreate it later.`
      : `Delete correlation rule "${rule.name}"?`
    if (!window.confirm(warn)) return

    setRulesNotice('')
    setRulesError('')
    try {
      const res = await apiFetch(`${API_URL}/rules/${rule._id}`, {
        method: 'DELETE',
      })
      if (res.ok) {
        setRulesNotice(`Deleted rule "${rule.name}".`)
        if (selectedItem?.type === 'rule' && selectedItem.data?._id === rule._id) {
          setSelectedItem(null)
        }
        fetchRules()
      } else {
        setRulesError(await extractErrorDetail(res))
      }
    } catch (err) {
      setRulesError(err.message)
    }
  }

  const handleTestNotification = async () => {
    setOpsTesting(true)
    setOpsNotice('')
    setOpsError('')
    try {
      const res = await apiFetch(`${API_URL}/system/notifications/test`, {
        method: 'POST',
      })
      if (res.ok) {
        const result = await res.json()
        if (result.delivered) {
          const smtpInfo =
            result.smtp?.status === 'sent'
              ? `SMTP sent via ${result.smtp.host}:${result.smtp.port}`
              : `SMTP: ${result.smtp?.status || 'skipped'}`
          const whInfo =
            result.webhook?.status === 'sent'
              ? ` · Webhook HTTP ${result.webhook.http_status}`
              : ''
          setOpsNotice(`Test notification delivered (${smtpInfo}${whInfo}). Check Mailpit UI to inspect HTML email.`)
        } else {
          const reason =
            result.smtp?.error || result.webhook?.error || result.reason || 'No channel delivered.'
          setOpsError(`Notification was not delivered: ${reason}`)
        }
      } else {
        setOpsError(await extractErrorDetail(res))
      }
    } catch (err) {
      setOpsError(err.message)
    } finally {
      setOpsTesting(false)
    }
  }

  const handleRunArchive = async () => {
    if (archiveDeleteDb) {
      const confirmed = window.confirm(
        'Archived logs will be permanently deleted from MongoDB after writing the .json.gz file. Continue?'
      )
      if (!confirmed) return
    }

    const parsedDays = parseInt(archiveRetentionDays, 10)
    const retentionValue = Number.isNaN(parsedDays) ? 7 : Math.max(0, Math.min(3650, parsedDays))

    setOpsArchiving(true)
    setOpsNotice('')
    setOpsError('')
    try {
      const res = await apiFetch(`${API_URL}/system/archives/run`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          retention_days: retentionValue,
          delete_from_db: Boolean(archiveDeleteDb),
        }),
      })
      if (res.ok) {
        const result = await res.json()
        if (result.status === 'archived') {
          const savings = Math.round((1 - Number(result.compression_ratio || 1)) * 100)
          setOpsNotice(
            `Archived ${result.archived_count} log(s) to ${result.filename} ` +
              `(${formatBytes(result.raw_bytes)} → ${formatBytes(result.compressed_bytes)}, ` +
              `${savings}% saved, deleted=${result.deleted_count}).`
          )
        } else {
          setOpsNotice(
            `No logs older than ${result.retention_days} day(s) matched for archiving. (Tip: set Retention to 0 for demo copy.)`
          )
        }
        fetchOperations()
      } else {
        setOpsError(await extractErrorDetail(res))
      }
    } catch (err) {
      setOpsError(err.message)
    } finally {
      setOpsArchiving(false)
    }
  }

  const handleDownloadArchive = async (filename) => {
    setOpsDownloading(filename)
    setOpsError('')
    try {
      const res = await apiFetch(
        `${API_URL}/system/archives/${encodeURIComponent(filename)}/download`
      )
      if (!res.ok) {
        setOpsError(await extractErrorDetail(res))
        return
      }
      const blob = await res.blob()
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.setAttribute('href', url)
      link.setAttribute('download', filename)
      document.body.appendChild(link)
      link.click()
      document.body.removeChild(link)
      URL.revokeObjectURL(url)
    } catch (err) {
      setOpsError(err.message)
    } finally {
      setOpsDownloading('')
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

  const headerTitle =
    activePage === 'custom-dashboards'
      ? 'CUSTOM DASHBOARDS'
      : activePage === 'rules'
      ? 'CORRELATION RULES'
      : activePage === 'operations'
      ? 'SYSTEM OPERATIONS'
      : activePage === 'audit'
      ? 'SECURITY AUDIT LOGS'
      : activePage.toUpperCase()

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
              className={`nav-item ${activePage === 'custom-dashboards' ? 'active' : ''}`}
              onClick={() => setActivePage('custom-dashboards')}
            >
              <span className="nav-icon">◫</span> Custom Dashboards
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
            <button
              className={`nav-item ${activePage === 'rules' ? 'active' : ''}`}
              onClick={() => setActivePage('rules')}
            >
              <span className="nav-icon">⚙</span> Rules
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
          <div className="nav-section">
            <span className="nav-label">SYSTEM</span>
            <button
              className={`nav-item ${activePage === 'operations' ? 'active' : ''}`}
              onClick={() => setActivePage('operations')}
            >
              <span className="nav-icon">⊞</span> Operations
            </button>
            {userRole === 'admin' && (
              <button
                className={`nav-item ${activePage === 'audit' ? 'active' : ''}`}
                onClick={() => setActivePage('audit')}
              >
                <span className="nav-icon">▤</span> Audit Logs
              </button>
            )}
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
              setActivePage('dashboard')
              setSelectedCustomDashboardId(null)
              setShowSaveDashModal(false)
              setSelectedItem(null)
              setSummaryAlert(null)
              setOpenAlertsCount(null)
              setAlertsNotice('')
              setAlertsError('')
              setAlertSearch('')
              setAlertStatusFilter('all')
              setAlertSeverityFilter('all')
              setAlertAgentFilter('all')
              setShowRuleModal(false)
              setRules([])
              setOpsNotif(null)
              setOpsScheduler(null)
              setOpsArchives([])
              setOpsNotice('')
              setOpsError('')
              setAuditLogs([])
              setAuditError('')
              setAuditSearch('')
              setAuditActionFilter('all')
              setAuditStatusFilter('all')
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
            <h2>{headerTitle}</h2>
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
                <DashboardView
                  data={data}
                  security={enrichedSecurity}
                  analytics={analytics}
                  agents={agents}
                  openAlertsCount={openAlertsCount}
                  onNavigate={(page) => setActivePage(page)}
                  onRefresh={() => {
                    fetchDashboard()
                    fetchAgents()
                  }}
                  onSelectAgent={(ag) => {
                    const fullAgent = agentsMap[ag.agent_id] || ag
                    setActivePage('agents')
                    setSelectedItem({ type: 'agent', data: fullAgent })
                  }}
                />
              )}
            </>
          )}

          {activePage === 'custom-dashboards' && (
            <CustomDashboardsView
              apiFetch={apiFetch}
              apiUrl={API_URL}
              user={customDashboardUser}
              selectedIdFromParent={selectedCustomDashboardId}
              onClearParentSelection={handleClearParentSelection}
              onOpenInLogs={handleOpenDashboardInLogs}
              onSelectLog={handleSelectCustomDashboardLog}
            />
          )}

          {activePage === 'logs' && (
            <section className="logs-page">
              <div className="page-header logs-header-flex">
                <div>
                  <h2>Live Logs</h2>
                  <p>
                    Click any row for details · Query syntax: <code>level:error</code>{' '}
                    <code>source:fim</code> <code>agent:kali</code> <code>event_id:9001</code>
                  </p>
                </div>
                <div className="header-actions">
                  <button
                    type="button"
                    className="btn-primary-rule"
                    onClick={() => setShowSaveDashModal(true)}
                  >
                    + Save as Dashboard
                  </button>
                  <button className="btn-refresh" onClick={fetchLogs}>Refresh</button>
                  <button className="btn-export-csv" onClick={() => exportToCSV(logs)}>Export CSV</button>
                </div>
              </div>

              <div className="logs-toolbar" style={{ flexWrap: 'wrap', gap: '8px' }}>
                <input
                  type="text"
                  placeholder="Query: e.g. level:error source:fim agent:kali event_id:9001 hosts"
                  className="logs-search"
                  style={{ minWidth: '240px', flex: '1 1 260px' }}
                  value={logSearch}
                  onChange={(e) => setLogSearch(e.target.value)}
                />
                <select className="logs-filter" value={logLevel} onChange={(e) => setLogLevel(e.target.value)}>
                  <option value="all">All Levels</option>
                  <option value="Information">Information</option>
                  <option value="Warning">Warning</option>
                  <option value="Error">Error</option>
                  <option value="Critical">Critical</option>
                  {!KNOWN_LOG_LEVELS.includes(logLevel) && (
                    <option value={logLevel}>{logLevel}</option>
                  )}
                </select>
                <select className="logs-filter" value={logSource} onChange={(e) => setLogSource(e.target.value)}>
                  <option value="all">All Sources</option>
                  <option value="Windows">Windows</option>
                  <option value="Linux">Linux</option>
                  <option value="Network">Network</option>
                  <option value="FIM Engine">FIM Engine</option>
                  <option value="FIM_INTEGRITY">FIM_INTEGRITY</option>
                  {!KNOWN_LOG_SOURCES.includes(logSource) && (
                    <option value={logSource}>{logSource}</option>
                  )}
                </select>
                <select className="logs-filter" value={logAgent} onChange={(e) => setLogAgent(e.target.value)}>
                  <option value="all">All Agents</option>
                  {agents.map((ag) => (
                    <option key={ag.agent_id} value={ag.agent_id}>
                      {ag.hostname || ag.agent_id}
                    </option>
                  ))}
                  {logAgent !== 'all' && !agents.some((ag) => ag.agent_id === logAgent) && (
                    <option value={logAgent}>{logAgent}</option>
                  )}
                </select>
                <input
                  type="number"
                  placeholder="Event ID"
                  className="logs-filter"
                  style={{ width: '110px' }}
                  value={logEventId}
                  onChange={(e) => setLogEventId(e.target.value)}
                />
                <select
                  className="logs-filter"
                  value={logRangePreset}
                  onChange={(e) => setLogRangePreset(e.target.value)}
                >
                  <option value="all">All Time</option>
                  <option value="15m">Last 15m</option>
                  <option value="1h">Last 1h</option>
                  <option value="6h">Last 6h</option>
                  <option value="24h">Last 24h</option>
                  <option value="7d">Last 7d</option>
                  <option value="30d">Last 30d</option>
                  <option value="custom">Custom Range</option>
                </select>
                <select
                  className="logs-filter"
                  value={logLimit}
                  onChange={(e) => setLogLimit(Number(e.target.value))}
                >
                  <option value={100}>100 rows</option>
                  <option value={250}>250 rows</option>
                  <option value={500}>500 rows</option>
                  <option value={1000}>1000 rows</option>
                </select>
                {logRangePreset === 'custom' && (
                  <>
                    <input
                      type="datetime-local"
                      className="logs-filter"
                      value={logStartTime}
                      onChange={(e) => setLogStartTime(e.target.value)}
                      title="Start time (local PKT)"
                    />
                    <input
                      type="datetime-local"
                      className="logs-filter"
                      value={logEndTime}
                      onChange={(e) => setLogEndTime(e.target.value)}
                      title="End time (local PKT)"
                    />
                  </>
                )}
                {(logSearch.trim() ||
                  logLevel !== 'all' ||
                  logSource !== 'all' ||
                  logAgent !== 'all' ||
                  logEventId.trim() ||
                  logRangePreset !== 'all') && (
                  <button
                    type="button"
                    className="btn-refresh"
                    onClick={() => {
                      setLogSearch('')
                      setLogLevel('all')
                      setLogSource('all')
                      setLogAgent('all')
                      setLogEventId('')
                      setLogRangePreset('all')
                      setLogStartTime('')
                      setLogEndTime('')
                    }}
                  >
                    Clear
                  </button>
                )}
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
              <div className="page-header logs-header-flex">
                <div>
                  <h2>
                    Security Alerts
                    {typeof openAlertsCount === 'number' && (
                      <span className="badge" style={{ marginLeft: 10, verticalAlign: 'middle' }}>
                        {openAlertsCount.toLocaleString()} Open
                      </span>
                    )}
                  </h2>
                  <p>
                    Showing {filteredAlerts.length} of {alerts.length} loaded alerts · Click any card for raw payload or generate a MITRE incident playbook
                  </p>
                </div>
                <div className="header-actions">
                  <button className="btn-refresh" onClick={fetchAlerts}>Refresh</button>
                  <button
                    className="btn-export-csv"
                    onClick={() => exportToCSV(filteredAlerts, 'sentinelcm_alerts.csv')}
                  >
                    Export CSV
                  </button>
                  {userRole === 'admin' && (
                    <button
                      type="button"
                      className="btn-resolve"
                      onClick={handleAcknowledgeAllAlerts}
                    >
                      Acknowledge All
                    </button>
                  )}
                </div>
              </div>

              <div className="logs-toolbar">
                <input
                  type="text"
                  placeholder="Search alerts, MITRE ID, rule, or message..."
                  className="logs-search"
                  value={alertSearch}
                  onChange={(e) => setAlertSearch(e.target.value)}
                />
                <select
                  className="logs-filter"
                  value={alertStatusFilter}
                  onChange={(e) => setAlertStatusFilter(e.target.value)}
                >
                  <option value="all">All Status</option>
                  <option value="open">Open Only</option>
                  <option value="resolved">Resolved Only</option>
                </select>
                <select
                  className="logs-filter"
                  value={alertSeverityFilter}
                  onChange={(e) => setAlertSeverityFilter(e.target.value)}
                >
                  <option value="all">All Severities</option>
                  <option value="Critical">Critical</option>
                  <option value="High">High</option>
                  <option value="Medium">Medium</option>
                  <option value="Low">Low</option>
                </select>
                <select
                  className="logs-filter"
                  value={alertAgentFilter}
                  onChange={(e) => setAlertAgentFilter(e.target.value)}
                >
                  <option value="all">All Agents</option>
                  {agents.map((ag) => (
                    <option key={ag.agent_id} value={ag.agent_id}>
                      {ag.hostname || ag.agent_id}
                    </option>
                  ))}
                </select>
                {hasActiveAlertFilters && (
                  <button
                    type="button"
                    className="btn-refresh"
                    onClick={() => {
                      setAlertSearch('')
                      setAlertStatusFilter('all')
                      setAlertSeverityFilter('all')
                      setAlertAgentFilter('all')
                    }}
                  >
                    Clear
                  </button>
                )}
              </div>

              {alertsNotice && <div className="status-banner ops-notice-ok">{alertsNotice}</div>}
              {alertsError && <div className="status-banner error-banner">{alertsError}</div>}
              <div className="alerts-container">
                {alerts.length === 0 ? (
                  <div className="logs-panel logs-empty">No security alerts triggered.</div>
                ) : filteredAlerts.length === 0 ? (
                  <div className="logs-panel logs-empty">No alerts match your current filters.</div>
                ) : (
                  filteredAlerts.map((alert, idx) => {
                    const sevRaw = String(alert.severity || alert.level || 'Warning')
                    const isHigh = ['error', 'critical', 'high'].includes(sevRaw.toLowerCase())
                    const ag = getAgentLabel(alert.agent_id)
                    const hasId = Boolean(alert._id || alert.id)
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
                              {sevRaw}
                            </span>
                            {alert.alert_type === 'Correlation Alert' && (
                              <span className="rule-type-badge">CORRELATION</span>
                            )}
                            {alert.mitre_id && (
                              <span className="mitre-badge" title={alert.mitre_tactic || 'MITRE ATT&CK'}>
                                {alert.mitre_id}
                                {alert.mitre_tactic ? ` · ${alert.mitre_tactic}` : ''}
                              </span>
                            )}
                            {alert.matched_count ? (
                              <span className="badge">
                                {alert.matched_count}x / {alert.window_seconds || 60}s
                              </span>
                            ) : null}
                            {alert.repeat_count > 1 ? (
                              <span
                                className="badge"
                                title={`Rolled up within cooldown window · Last seen: ${formatPST(alert.last_seen || alert.timestamp)}`}
                              >
                                {alert.repeat_count}x repeated
                              </span>
                            ) : null}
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

                        {hasId && (
                          <div className="alert-card-actions">
                            <button
                              type="button"
                              className="incident-summary-btn"
                              onClick={(e) => {
                                e.stopPropagation()
                                setSummaryAlert(alert)
                              }}
                            >
                              {alert.ai_summary ? 'View Summary' : 'Generate Summary'}
                            </button>
                            {userRole === 'admin' && !alert.acknowledged && (
                              <button
                                type="button"
                                className="btn-resolve"
                                onClick={(e) => handleAcknowledgeAlert(e, alert)}
                              >
                                Acknowledge
                              </button>
                            )}
                          </div>
                        )}
                      </div>
                    )
                  })
                )}
              </div>
            </div>
          )}

          {activePage === 'rules' && (
            <section className="logs-page">
              <div className="page-header logs-header-flex">
                <div>
                  <h2>Correlation Rule Engine</h2>
                  <p>
                    Sliding-window detection rules evaluated in real time on ingested logs, FIM, and UDP syslog{' '}
                    {rulesEngine && (
                      <span className="engine-pill">
                        Active in cache: {rulesEngine.cached_enabled_rules} · Live buckets: {rulesEngine.active_window_buckets}
                      </span>
                    )}
                  </p>
                </div>
                <div className="header-actions">
                  <button className="btn-refresh" onClick={fetchRules}>Refresh</button>
                  {userRole === 'admin' && (
                    <button
                      className="btn-primary-rule"
                      onClick={() => {
                        setRuleFormError('')
                        setRuleForm(INITIAL_RULE_FORM)
                        setShowRuleModal(true)
                      }}
                    >
                      + New Rule
                    </button>
                  )}
                </div>
              </div>

              {userRole !== 'admin' && (
                <div className="status-banner">
                  Read-only access — Admin role is required to create, toggle, or delete correlation rules.
                </div>
              )}
              {rulesNotice && <div className="status-banner">{rulesNotice}</div>}
              {rulesError && <div className="status-banner error-banner">{rulesError}</div>}

              {rulesLoading ? (
                <div className="logs-panel logs-empty"><strong>Loading correlation rules...</strong></div>
              ) : rules.length === 0 ? (
                <div className="logs-panel logs-empty">No correlation rules configured yet.</div>
              ) : (
                <div className="rules-list">
                  {rules.map((rule) => {
                    const sevLower = String(rule.severity || 'High').toLowerCase()
                    const isHigh = ['critical', 'high'].includes(sevLower)
                    return (
                      <div
                        key={rule._id}
                        className={`rule-card clickable ${rule.enabled ? '' : 'rule-disabled'}`}
                        onClick={() => setSelectedItem({ type: 'rule', data: rule })}
                      >
                        <div className="rule-card-top">
                          <div className="alert-tags">
                            <span className={`severity-tag ${isHigh ? 'high' : 'medium'}`}>
                              {rule.severity}
                            </span>
                            <span className={`rule-state-pill ${rule.enabled ? 'on' : 'off'}`}>
                              {rule.enabled ? 'ENABLED' : 'DISABLED'}
                            </span>
                            <span className="badge">{rule.is_builtin ? 'Built-in' : 'Custom'}</span>
                            {rule.mitre_id && (
                              <span className="mitre-badge" title={rule.mitre_tactic || 'MITRE ATT&CK'}>
                                {rule.mitre_id}
                                {rule.mitre_tactic ? ` · ${rule.mitre_tactic}` : ''}
                              </span>
                            )}
                          </div>

                          {userRole === 'admin' && (
                            <div className="rule-actions">
                              <button
                                className={`btn-toggle-rule ${rule.enabled ? 'disable' : 'enable'}`}
                                onClick={(e) => handleToggleRule(e, rule)}
                              >
                                {rule.enabled ? 'Disable' : 'Enable'}
                              </button>
                              <button
                                className="btn-delete-rule"
                                onClick={(e) => handleDeleteRule(e, rule)}
                              >
                                Delete
                              </button>
                            </div>
                          )}
                        </div>

                        <h4 className="alert-title-text">{rule.name}</h4>
                        {rule.description && <p className="rule-desc">{rule.description}</p>}

                        <div className="rule-meta-grid">
                          <div className="rule-meta-item">
                            <span className="rule-meta-label">Condition</span>
                            <code className="rule-condition">{describeRuleConditions(rule)}</code>
                          </div>
                          <div className="rule-meta-item">
                            <span className="rule-meta-label">Window</span>
                            <span>
                              {rule.threshold} event(s) / {rule.window_seconds}s · Cooldown {rule.cooldown_seconds}s
                              {rule.group_by_agent ? ' · Per-Agent' : ' · Global'}
                            </span>
                          </div>
                          <div className="rule-meta-item">
                            <span className="rule-meta-label">Triggered</span>
                            <span>
                              <strong>{rule.trigger_count || 0}</strong> time(s)
                              {rule.last_triggered
                                ? ` · Last: ${formatPST(rule.last_triggered)} (${timeAgo(rule.last_triggered)})`
                                : ' · Never'}
                            </span>
                          </div>
                        </div>
                      </div>
                    )
                  })}
                </div>
              )}
            </section>
          )}

          {activePage === 'agents' && (
            <section className="logs-page">
              <div className="page-header">
                <div>
                  <h2>Monitored Agents</h2>
                  <p>Hover any Threat Score badge for breakdown, or click a row for full endpoint details</p>
                </div>
                <button className="btn-refresh" onClick={fetchAgents}>Refresh</button>
              </div>
              <div className="logs-panel">
                <div className="logs-table">
                  <div className="logs-table-header agents-table-grid-scored">
                    <span>Agent ID</span>
                    <span>Hostname</span>
                    <span>IP Address</span>
                    <span>OS</span>
                    <span>Status</span>
                    <span>Threat Score</span>
                    <span>Last Heartbeat</span>
                  </div>
                  {agents.length === 0 ? (
                    <div className="logs-empty">No agents registered yet.</div>
                  ) : (
                    agents.map((ag, idx) => {
                      const isOnline = (ag.status || '').toLowerCase() === 'online'
                      return (
                        <div
                          className="logs-table-row agents-table-grid-scored clickable"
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
                          <span>
                            <ThreatScoreBadge
                              score={ag.threat_score}
                              riskLevel={ag.risk_level}
                              breakdown={ag.score_breakdown}
                            />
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

          {activePage === 'operations' && (
            <section className="ops-page">
              <div className="page-header logs-header-flex">
                <div>
                  <h2>System Operations</h2>
                  <p>Manage provider-agnostic SMTP/Webhook alerting and automated .json.gz log archiving</p>
                </div>
                <div className="header-actions">
                  <button className="btn-refresh" onClick={fetchOperations}>Refresh</button>
                  <a
                    className="btn-mailpit"
                    href={MAILPIT_URL}
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    Open Mailpit UI ↗
                  </a>
                </div>
              </div>

              {userRole !== 'admin' && (
                <div className="status-banner">
                  Read-only access — Admin role is required to send test notifications, trigger archives, or download files.
                </div>
              )}
              {opsNotice && <div className="status-banner ops-notice-ok">{opsNotice}</div>}
              {opsError && <div className="status-banner error-banner">{opsError}</div>}

              {opsLoading && !opsNotif && !opsScheduler ? (
                <div className="logs-panel logs-empty"><strong>Loading operations status...</strong></div>
              ) : (
                <>
                  <div className="ops-grid">
                    {/* Alerting Card */}
                    <div className="panel ops-card">
                      <div className="ops-card-head">
                        <h3>Alerting (SMTP &amp; Webhook)</h3>
                        <div className="alert-tags">
                          <span className={`rule-state-pill ${opsNotif?.smtp_enabled ? 'on' : 'off'}`}>
                            {opsNotif?.smtp_enabled ? 'SMTP ON' : 'SMTP OFF'}
                          </span>
                          <span className={`rule-state-pill ${opsNotif?.webhook_configured ? 'on' : 'off'}`}>
                            {opsNotif?.webhook_configured ? 'WEBHOOK ON' : 'WEBHOOK OFF'}
                          </span>
                        </div>
                      </div>

                      <div className="ops-kv-list">
                        <div className="ops-kv">
                          <span>SMTP Server</span>
                          <code className="rule-condition">
                            {opsNotif?.smtp_host ? `${opsNotif.smtp_host}:${opsNotif.smtp_port}` : 'Not configured'}
                          </code>
                        </div>
                        <div className="ops-kv">
                          <span>Transport Security</span>
                          <strong>
                            {opsNotif?.smtp_use_tls
                              ? 'Implicit TLS'
                              : opsNotif?.smtp_starttls
                              ? 'STARTTLS'
                              : 'Plain (Local Relay)'}
                          </strong>
                        </div>
                        <div className="ops-kv">
                          <span>Auth</span>
                          <strong>{opsNotif?.smtp_auth_configured ? 'Configured' : 'None (Open Relay)'}</strong>
                        </div>
                        <div className="ops-kv">
                          <span>Sender</span>
                          <span className="ops-val-mono">{opsNotif?.smtp_from || 'N/A'}</span>
                        </div>
                        <div className="ops-kv">
                          <span>Recipients</span>
                          <span className="ops-val-mono">
                            {opsNotif?.smtp_to?.length ? opsNotif.smtp_to.join(', ') : 'None'}
                          </span>
                        </div>
                        <div className="ops-kv">
                          <span>Min Severity / Cooldown</span>
                          <strong>
                            {opsNotif?.min_severity || 'High'} · {opsNotif?.cooldown_seconds ?? 60}s
                          </strong>
                        </div>
                      </div>

                      {userRole === 'admin' && (
                        <div className="ops-card-actions">
                          <button
                            className="btn-primary-rule"
                            disabled={opsTesting}
                            onClick={handleTestNotification}
                          >
                            {opsTesting ? 'Sending...' : 'Send Test Email'}
                          </button>
                        </div>
                      )}
                    </div>

                    {/* Archive Scheduler Card */}
                    <div className="panel ops-card">
                      <div className="ops-card-head">
                        <h3>Log Archive Scheduler (.json.gz)</h3>
                        <span className={`rule-state-pill ${opsScheduler?.running ? 'on' : 'off'}`}>
                          {opsScheduler?.running ? 'RUNNING' : 'STOPPED'}
                        </span>
                      </div>

                      <div className="ops-kv-list">
                        <div className="ops-kv">
                          <span>Schedule Interval</span>
                          <strong>Every {opsScheduler?.interval_hours ?? 24} hour(s)</strong>
                        </div>
                        <div className="ops-kv">
                          <span>Default Retention</span>
                          <strong>{opsScheduler?.retention_days ?? 7} day(s)</strong>
                        </div>
                        <div className="ops-kv">
                          <span>Archive Directory</span>
                          <code className="rule-condition">{opsScheduler?.archive_dir || '/app/archives'}</code>
                        </div>
                        <div className="ops-kv">
                          <span>Next Scheduled Run</span>
                          <span>
                            {opsScheduler?.next_run_utc
                              ? formatPST(opsScheduler.next_run_utc)
                              : 'Not scheduled'}
                          </span>
                        </div>
                        <div className="ops-kv">
                          <span>Saved Archives</span>
                          <strong>{opsArchives.length} file(s)</strong>
                        </div>
                      </div>

                      {userRole === 'admin' && (
                        <div className="ops-archive-controls">
                          <div className="ops-control-row">
                            <label className="ops-inline-field">
                              <span>Retention (days)</span>
                              <input
                                type="number"
                                min={0}
                                max={3650}
                                value={archiveRetentionDays}
                                onChange={(e) => setArchiveRetentionDays(e.target.value)}
                              />
                            </label>
                            <label className="ops-checkbox-label">
                              <input
                                type="checkbox"
                                checked={archiveDeleteDb}
                                onChange={(e) => setArchiveDeleteDb(e.target.checked)}
                              />
                              Delete archived logs from DB
                            </label>
                          </div>
                          <button
                            className="btn-export-csv"
                            disabled={opsArchiving}
                            onClick={handleRunArchive}
                          >
                            {opsArchiving ? 'Archiving...' : 'Run Archive Now'}
                          </button>
                        </div>
                      )}
                    </div>
                  </div>

                  {/* Cold Archives Table */}
                  <div className="panel ops-archives-panel">
                    <div className="ops-card-head">
                      <h3>Cold Archives (.json.gz)</h3>
                      <span className="badge">{opsArchives.length} archive(s)</span>
                    </div>

                    <div className="ops-table-wrap">
                      <div className="logs-table">
                        <div className="logs-table-header ops-archives-grid">
                          <span>Filename</span>
                          <span>Size</span>
                          <span>SHA-256 Checksum</span>
                          <span>Created (PKT)</span>
                          <span>Action</span>
                        </div>
                        {opsArchives.length === 0 ? (
                          <div className="logs-empty ops-empty-sm">
                            No compressed archives created yet. Run an archive above with Retention = 0 to test safely.
                          </div>
                        ) : (
                          opsArchives.map((arch) => (
                            <div className="logs-table-row ops-archives-grid" key={arch.filename}>
                              <span className="log-agent" style={{ color: '#f1f5f9' }} title={arch.filename}>
                                {arch.filename}
                              </span>
                              <span>
                                <strong className="badge">{formatBytes(arch.size_bytes)}</strong>
                              </span>
                              <span className="log-agent" title={arch.sha256}>
                                {arch.sha256 ? `${arch.sha256.slice(0, 18)}...` : 'N/A'}
                              </span>
                              <span className="cell-stack">
                                <span className="log-timestamp">{formatPST(arch.modified_utc)}</span>
                                <span className="cell-sub">{timeAgo(arch.modified_utc)}</span>
                              </span>
                              <span>
                                {userRole === 'admin' ? (
                                  <button
                                    className="btn-resolve"
                                    disabled={opsDownloading === arch.filename}
                                    onClick={() => handleDownloadArchive(arch.filename)}
                                  >
                                    {opsDownloading === arch.filename ? 'Saving...' : 'Download'}
                                  </button>
                                ) : (
                                  <span>—</span>
                                )}
                              </span>
                            </div>
                          ))
                        )}
                      </div>
                    </div>
                  </div>
                </>
              )}
            </section>
          )}

          {activePage === 'audit' && userRole === 'admin' && (
            <section className="logs-page">
              <div className="page-header logs-header-flex">
                <div>
                  <h2>Security Audit Trail</h2>
                  <p>
                    Immutable admin-only record of logins, alert acknowledgments, FIM restores, and config actions · Showing {filteredAuditLogs.length} of {auditLogs.length}
                  </p>
                </div>
                <div className="header-actions">
                  <button className="btn-refresh" onClick={fetchAuditLogs}>Refresh</button>
                  <button
                    className="btn-export-csv"
                    onClick={() => exportToCSV(filteredAuditLogs, 'sentinelcm_audit_logs.csv')}
                  >
                    Export CSV
                  </button>
                </div>
              </div>

              <div className="logs-toolbar">
                <input
                  type="text"
                  placeholder="Search user, action, resource, details, or IP..."
                  className="logs-search"
                  value={auditSearch}
                  onChange={(e) => setAuditSearch(e.target.value)}
                />
                <select
                  className="logs-filter"
                  value={auditActionFilter}
                  onChange={(e) => setAuditActionFilter(e.target.value)}
                >
                  <option value="all">All Actions</option>
                  {auditActionOptions.map((act) => (
                    <option key={act} value={act}>{act}</option>
                  ))}
                </select>
                <select
                  className="logs-filter"
                  value={auditStatusFilter}
                  onChange={(e) => setAuditStatusFilter(e.target.value)}
                >
                  <option value="all">All Status</option>
                  <option value="SUCCESS">SUCCESS</option>
                  <option value="FAILED">FAILED</option>
                </select>
              </div>

              {auditError && <div className="status-banner error-banner">{auditError}</div>}

              <div className="logs-panel" style={{ overflowX: 'auto' }}>
                <div className="logs-table">
                  <div className="logs-table-header" style={AUDIT_GRID_STYLE}>
                    <span>Timestamp (PKT)</span>
                    <span>User</span>
                    <span>Action</span>
                    <span>Resource</span>
                    <span>Status</span>
                    <span>IP Address</span>
                    <span>Details</span>
                  </div>
                  {auditLoading ? (
                    <div className="logs-empty"><strong>Loading audit logs...</strong></div>
                  ) : auditLogs.length === 0 ? (
                    <div className="logs-empty">No audit trail entries recorded yet.</div>
                  ) : filteredAuditLogs.length === 0 ? (
                    <div className="logs-empty">No audit entries match your filters.</div>
                  ) : (
                    filteredAuditLogs.map((entry, idx) => {
                      const isOk = String(entry.status || '').toUpperCase() === 'SUCCESS'
                      return (
                        <div
                          className="logs-table-row clickable"
                          style={AUDIT_GRID_STYLE}
                          key={entry._id || idx}
                          onClick={() => setSelectedItem({ type: 'audit', data: entry })}
                        >
                          <span className="cell-stack">
                            <span className="log-timestamp">{formatPST(entry.timestamp)}</span>
                            <span className="cell-sub">{timeAgo(entry.timestamp)}</span>
                          </span>
                          <span style={{ color: '#f8fafc', fontWeight: 600 }} title={entry.user}>
                            {entry.user || 'system'}
                          </span>
                          <span>
                            <span className="badge" title={entry.action}>{entry.action || 'UNKNOWN'}</span>
                          </span>
                          <span className="log-agent" title={entry.resource}>
                            {entry.resource || 'N/A'}
                          </span>
                          <span>
                            <strong className={`level-badge level-${isOk ? 'online' : 'error'}`}>
                              {entry.status || 'UNKNOWN'}
                            </strong>
                          </span>
                          <span className="log-agent">{entry.ip_address || 'N/A'}</span>
                          <span
                            style={{
                              color: '#cbd5e1',
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap',
                            }}
                            title={entry.details}
                          >
                            {entry.details || '—'}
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

      {/* Save Live Logs Query as Custom Dashboard Modal */}
      {showSaveDashModal && (
        <SaveDashboardModal
          apiFetch={apiFetch}
          apiUrl={API_URL}
          isAdmin={userRole === 'admin'}
          mode="create"
          initialValues={{
            search: logSearch,
            level: logLevel,
            source: logSource,
            agent_id: logAgent,
            event_id: logEventId.trim() || null,
            time_mode: logRangePreset === 'custom' ? 'fixed' : 'relative',
            relative_range: logRangePreset === 'custom' ? '24h' : logRangePreset,
            start_local: logRangePreset === 'custom' ? logStartTime : '',
            end_local: logRangePreset === 'custom' ? logEndTime : '',
            log_limit: Math.min(500, Math.max(10, Number(logLimit) || 100)),
          }}
          onClose={() => setShowSaveDashModal(false)}
          onSaved={handleDashboardSavedFromLogs}
        />
      )}

      {/* Create Correlation Rule Modal (Admin Only) */}
      {showRuleModal && (
        <div className="modal-overlay" onClick={() => setShowRuleModal(false)}>
          <div className="modal-card rule-modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Create Custom Correlation Rule</h3>
              <button className="modal-close" onClick={() => setShowRuleModal(false)}>×</button>
            </div>
            <form className="modal-body rule-form" onSubmit={handleCreateRule}>
              {ruleFormError && <div className="status-banner error-banner">{ruleFormError}</div>}

              <div className="rule-form-grid">
                <div className="rule-field rule-field-full">
                  <label>Rule Name *</label>
                  <input
                    type="text"
                    required
                    minLength={3}
                    placeholder="e.g., Suspicious Encoded PowerShell"
                    value={ruleForm.name}
                    onChange={(e) => setRuleForm({ ...ruleForm, name: e.target.value })}
                  />
                </div>

                <div className="rule-field rule-field-full">
                  <label>Description</label>
                  <input
                    type="text"
                    placeholder="Short description of what this rule detects"
                    value={ruleForm.description}
                    onChange={(e) => setRuleForm({ ...ruleForm, description: e.target.value })}
                  />
                </div>

                <div className="rule-field">
                  <label>Severity</label>
                  <select
                    value={ruleForm.severity}
                    onChange={(e) => setRuleForm({ ...ruleForm, severity: e.target.value })}
                  >
                    <option value="Critical">Critical</option>
                    <option value="High">High</option>
                    <option value="Medium">Medium</option>
                    <option value="Low">Low</option>
                  </select>
                </div>

                <div className="rule-field">
                  <label>Source (optional)</label>
                  <input
                    type="text"
                    placeholder="e.g., Network, FIM, Windows, Linux"
                    value={ruleForm.match_source}
                    onChange={(e) => setRuleForm({ ...ruleForm, match_source: e.target.value })}
                  />
                </div>

                <div className="rule-field">
                  <label>Log Level (optional)</label>
                  <select
                    value={ruleForm.match_level}
                    onChange={(e) => setRuleForm({ ...ruleForm, match_level: e.target.value })}
                  >
                    <option value="">Any Level</option>
                    <option value="Information">Information</option>
                    <option value="Warning">Warning</option>
                    <option value="Error">Error</option>
                    <option value="Critical">Critical</option>
                  </select>
                </div>

                <div className="rule-field">
                  <label>Event ID (optional)</label>
                  <input
                    type="number"
                    placeholder="e.g., 4625"
                    value={ruleForm.match_event_id}
                    onChange={(e) => setRuleForm({ ...ruleForm, match_event_id: e.target.value })}
                  />
                </div>

                <div className="rule-field rule-field-full">
                  <label>Keywords (comma-separated OR match)</label>
                  <input
                    type="text"
                    placeholder="e.g., -EncodedCommand, mimikatz, Failed password"
                    value={ruleForm.keyword}
                    onChange={(e) => setRuleForm({ ...ruleForm, keyword: e.target.value })}
                  />
                </div>

                <div className="rule-field">
                  <label>Threshold (events)</label>
                  <input
                    type="number"
                    min={1}
                    max={1000}
                    required
                    value={ruleForm.threshold}
                    onChange={(e) => setRuleForm({ ...ruleForm, threshold: e.target.value })}
                  />
                </div>

                <div className="rule-field">
                  <label>Window (seconds)</label>
                  <input
                    type="number"
                    min={1}
                    max={86400}
                    required
                    value={ruleForm.window_seconds}
                    onChange={(e) => setRuleForm({ ...ruleForm, window_seconds: e.target.value })}
                  />
                </div>

                <div className="rule-field">
                  <label>Cooldown (seconds)</label>
                  <input
                    type="number"
                    min={0}
                    max={86400}
                    required
                    value={ruleForm.cooldown_seconds}
                    onChange={(e) => setRuleForm({ ...ruleForm, cooldown_seconds: e.target.value })}
                  />
                </div>

                <div className="rule-field">
                  <label>MITRE Technique ID (optional)</label>
                  <input
                    type="text"
                    placeholder="e.g., T1059"
                    value={ruleForm.mitre_id}
                    onChange={(e) => setRuleForm({ ...ruleForm, mitre_id: e.target.value })}
                  />
                </div>

                <div className="rule-field">
                  <label>MITRE Tactic (optional)</label>
                  <input
                    type="text"
                    placeholder="e.g., Execution"
                    value={ruleForm.mitre_tactic}
                    onChange={(e) => setRuleForm({ ...ruleForm, mitre_tactic: e.target.value })}
                  />
                </div>

                <div className="rule-field rule-checkbox-row">
                  <label>
                    <input
                      type="checkbox"
                      checked={ruleForm.group_by_agent}
                      onChange={(e) => setRuleForm({ ...ruleForm, group_by_agent: e.target.checked })}
                    />{' '}
                    Count events per agent
                  </label>
                  <label>
                    <input
                      type="checkbox"
                      checked={ruleForm.enabled}
                      onChange={(e) => setRuleForm({ ...ruleForm, enabled: e.target.checked })}
                    />{' '}
                    Start enabled
                  </label>
                </div>
              </div>

              <div className="rule-form-actions">
                <button
                  type="button"
                  className="btn-refresh"
                  onClick={() => setShowRuleModal(false)}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="btn-primary-rule"
                  disabled={ruleSubmitting}
                >
                  {ruleSubmitting ? 'Creating...' : 'Create Rule'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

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
                {selectedItem.type === 'rule' && 'Correlation Rule Details'}
                {selectedItem.type === 'audit' && 'Security Audit Log Details'}
              </h3>
              <button className="modal-close" onClick={() => setSelectedItem(null)}>×</button>
            </div>
            <div className="modal-body">
              <div className="detail-grid">
                {selectedItem.type !== 'rule' && selectedItem.type !== 'audit' && (
                  <div className="detail-field">
                    <label>Agent</label>
                    <span>
                      {getAgentLabel(selectedItem.data.agent_id).name} ({selectedItem.data.agent_id || 'N/A'})
                    </span>
                  </div>
                )}
                {selectedItem.type === 'audit' && (
                  <>
                    <div className="detail-field">
                      <label>User</label>
                      <span>{selectedItem.data.user || 'system'}</span>
                    </div>
                    <div className="detail-field">
                      <label>Action</label>
                      <span>{selectedItem.data.action || 'N/A'}</span>
                    </div>
                    <div className="detail-field">
                      <label>Resource</label>
                      <span>{selectedItem.data.resource || 'N/A'}</span>
                    </div>
                  </>
                )}
                <div className="detail-field">
                  <label>{selectedItem.type === 'rule' ? 'Last Updated (PKT)' : 'Timestamp (PKT)'}</label>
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
                {selectedItem.data.event_id !== undefined && selectedItem.data.event_id !== null && (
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
                {selectedItem.data.mitre_id && (
                  <div className="detail-field">
                    <label>MITRE ATT&amp;CK</label>
                    <span>
                      {selectedItem.data.mitre_id}
                      {selectedItem.data.mitre_tactic ? ` (${selectedItem.data.mitre_tactic})` : ''}
                    </span>
                  </div>
                )}
                {selectedItem.data.rule_name && (
                  <div className="detail-field">
                    <label>Triggered Rule</label>
                    <span>{selectedItem.data.rule_name}</span>
                  </div>
                )}
                {selectedItem.data.matched_count !== undefined && selectedItem.data.matched_count !== null && (
                  <div className="detail-field">
                    <label>Matched Window</label>
                    <span>
                      {selectedItem.data.matched_count} event(s) in {selectedItem.data.window_seconds || 60}s
                    </span>
                  </div>
                )}
                {selectedItem.data.repeat_count > 1 && (
                  <div className="detail-field">
                    <label>Repeated Count</label>
                    <span>
                      {selectedItem.data.repeat_count}x (Last seen: {formatPST(selectedItem.data.last_seen || selectedItem.data.timestamp)})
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

              {selectedItem.type === 'agent' && (
                <div className="detail-breakdown-box">
                  <div className="detail-breakdown-row">
                    <span className="detail-section-label" style={{ margin: 0 }}>Dynamic Threat Score</span>
                    <ThreatScoreBadge
                      score={selectedItem.data.threat_score}
                      riskLevel={selectedItem.data.risk_level}
                      breakdown={selectedItem.data.score_breakdown}
                    />
                  </div>
                  {selectedItem.data.score_breakdown && (
                    <div className="detail-breakdown-chips">
                      <span className="summary-ioc-chip">
                        Alerts: +{selectedItem.data.score_breakdown.alert_points ?? 0} ({selectedItem.data.score_breakdown.open_alerts ?? 0} open)
                      </span>
                      <span className="summary-ioc-chip">
                        FIM Drifts: +{selectedItem.data.score_breakdown.fim_drift_points ?? 0} ({selectedItem.data.score_breakdown.active_fim_drifts ?? 0})
                      </span>
                      <span className="summary-ioc-chip">
                        Multi-stage: +{selectedItem.data.score_breakdown.multi_stage_bonus ?? 0}
                      </span>
                      {selectedItem.data.score_breakdown.mitre_techniques?.length > 0 && (
                        <span className="summary-ioc-chip">
                          MITRE: {selectedItem.data.score_breakdown.mitre_techniques.join(', ')}
                        </span>
                      )}
                    </div>
                  )}
                </div>
              )}

              {selectedItem.type === 'alert' && (selectedItem.data._id || selectedItem.data.id) && (
                <div className="detail-modal-toolbar">
                  <button
                    type="button"
                    className="incident-summary-btn"
                    onClick={() => setSummaryAlert(selectedItem.data)}
                  >
                    {selectedItem.data.ai_summary ? 'View Incident Summary' : 'Generate Incident Summary'}
                  </button>
                  {userRole === 'admin' && !selectedItem.data.acknowledged && (
                    <button
                      type="button"
                      className="btn-resolve"
                      onClick={(e) => handleAcknowledgeAlert(e, selectedItem.data)}
                    >
                      Acknowledge Alert
                    </button>
                  )}
                </div>
              )}

              {selectedItem.type === 'audit' && selectedItem.data.details && (
                <div>
                  <span className="detail-section-label">Action Details</span>
                  <div className="detail-message-box">{selectedItem.data.details}</div>
                </div>
              )}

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

      {/* Incident Summary Playbook / LLM Modal */}
      {summaryAlert && (
        <IncidentSummaryModal
          alert={summaryAlert}
          apiFetch={apiFetch}
          apiUrl={API_URL}
          onClose={() => setSummaryAlert(null)}
        />
      )}
    </div>
  )
}

export default App