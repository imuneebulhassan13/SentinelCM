import React, { useEffect, useState } from 'react'
import './CustomDashboardsView.css'

const RELATIVE_OPTIONS = [
  { value: '15m', label: 'Last 15 minutes' },
  { value: '1h', label: 'Last 1 hour' },
  { value: '6h', label: 'Last 6 hours' },
  { value: '24h', label: 'Last 24 hours' },
  { value: '7d', label: 'Last 7 days' },
  { value: '30d', label: 'Last 30 days' },
  { value: 'all', label: 'All time' },
]

function isoToLocalInput(iso) {
  if (!iso) return ''
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return ''
  const pad = (n) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`
}

function localInputToIso(val) {
  if (!val) return null
  const d = new Date(val)
  if (Number.isNaN(d.getTime())) return null
  return d.toISOString()
}

export default function SaveDashboardModal({
  apiFetch,
  apiUrl,
  isAdmin = false,
  mode = 'create',
  dashboardId = null,
  initialValues = {},
  onClose,
  onSaved,
}) {
  const [name, setName] = useState(initialValues.name || '')
  const [description, setDescription] = useState(initialValues.description || '')
  const [search, setSearch] = useState(initialValues.search || '')
  const [level, setLevel] = useState(initialValues.level || 'all')
  const [source, setSource] = useState(initialValues.source || 'all')
  const [agentId, setAgentId] = useState(initialValues.agent_id || 'all')
  const [eventId, setEventId] = useState(
    initialValues.event_id !== null && initialValues.event_id !== undefined
      ? String(initialValues.event_id)
      : ''
  )
  const [timeMode, setTimeMode] = useState(initialValues.time_mode || 'relative')
  const [relativeRange, setRelativeRange] = useState(initialValues.relative_range || '24h')
  const [startLocal, setStartLocal] = useState(
    initialValues.start_local !== undefined
      ? initialValues.start_local
      : isoToLocalInput(initialValues.start_time)
  )
  const [endLocal, setEndLocal] = useState(
    initialValues.end_local !== undefined
      ? initialValues.end_local
      : isoToLocalInput(initialValues.end_time)
  )
  const [visibility, setVisibility] = useState(
    isAdmin ? (initialValues.visibility || 'shared') : 'private'
  )
  const [logLimit, setLogLimit] = useState(String(initialValues.log_limit || 50))
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    const onKey = (e) => {
      if (e.key === 'Escape') onClose?.()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  async function handleSubmit(e) {
    e.preventDefault()
    setError('')

    const cleanName = name.trim()
    if (cleanName.length < 2) {
      setError('Dashboard name must be at least 2 characters.')
      return
    }

    const parsedLimit = Math.min(500, Math.max(10, parseInt(logLimit, 10) || 50))
    const trimmedEvent = eventId.trim()
    if (trimmedEvent && !/^-?\d+$/.test(trimmedEvent)) {
      setError('Event ID must be an integer.')
      return
    }

    const payload = {
      name: cleanName,
      description: description.trim(),
      search: search.trim(),
      level: level.trim() || 'all',
      source: source.trim() || 'all',
      agent_id: agentId.trim() || 'all',
      event_id: trimmedEvent ? parseInt(trimmedEvent, 10) : null,
      time_mode: timeMode,
      relative_range: relativeRange,
      start_time: timeMode === 'fixed' ? localInputToIso(startLocal) : null,
      end_time: timeMode === 'fixed' ? localInputToIso(endLocal) : null,
      visibility: isAdmin ? visibility : 'private',
      log_limit: parsedLimit,
    }

    if (timeMode === 'fixed' && !payload.start_time && !payload.end_time) {
      setError('Fixed time mode requires a start time or end time.')
      return
    }

    setSaving(true)
    try {
      const isEdit = mode === 'edit' && dashboardId
      const url = isEdit
        ? `${apiUrl}/custom-dashboards/${encodeURIComponent(dashboardId)}`
        : `${apiUrl}/custom-dashboards`
      const res = await apiFetch(url, {
        method: isEdit ? 'PUT' : 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      })

      if (!res.ok) {
        const body = await res.json().catch(() => ({}))
        throw new Error(body.detail || `Request failed (${res.status})`)
      }

      const saved = await res.json()
      onSaved?.(saved)
    } catch (err) {
      setError(err.message || 'Failed to save dashboard.')
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="cd-modal-backdrop" onClick={onClose}>
      <div className="cd-modal" onClick={(e) => e.stopPropagation()}>
        <div className="cd-modal-head">
          <h3>{mode === 'edit' ? 'Edit Custom Dashboard' : 'Save Query as Dashboard'}</h3>
          <button type="button" className="cd-btn cd-btn-sm" onClick={onClose}>
            ✕
          </button>
        </div>

        <form onSubmit={handleSubmit}>
          <div className="cd-form-grid">
            <div className="cd-field cd-form-full">
              <label>Dashboard Name *</label>
              <input
                className="cd-input"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g., SSH Brute-Force Watch"
                maxLength={80}
                required
                autoFocus
              />
            </div>

            <div className="cd-field cd-form-full">
              <label>Description</label>
              <textarea
                className="cd-textarea"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="What threats or activity does this view monitor?"
                maxLength={300}
              />
            </div>

            <div className="cd-field cd-form-full">
              <label>Search Query</label>
              <input
                className="cd-input"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="e.g., level:error source:FIM event_id:9001"
                maxLength={400}
              />
            </div>

            <div className="cd-field">
              <label>Level</label>
              <select className="cd-select" value={level} onChange={(e) => setLevel(e.target.value)}>
                <option value="all">All levels</option>
                <option value="Critical">Critical</option>
                <option value="Error">Error</option>
                <option value="Warning">Warning</option>
                <option value="Information">Information</option>
                <option value="Info">Info</option>
              </select>
            </div>

            <div className="cd-field">
              <label>Source</label>
              <input
                className="cd-input"
                value={source}
                onChange={(e) => setSource(e.target.value)}
                placeholder="all"
              />
            </div>

            <div className="cd-field">
              <label>Agent ID / Hostname</label>
              <input
                className="cd-input"
                value={agentId}
                onChange={(e) => setAgentId(e.target.value)}
                placeholder="all"
              />
            </div>

            <div className="cd-field">
              <label>Event ID (optional)</label>
              <input
                className="cd-input"
                value={eventId}
                onChange={(e) => setEventId(e.target.value)}
                placeholder="e.g., 4625 or 9001"
              />
            </div>

            <div className="cd-field">
              <label>Time Window Mode</label>
              <select
                className="cd-select"
                value={timeMode}
                onChange={(e) => setTimeMode(e.target.value)}
              >
                <option value="relative">Rolling (live)</option>
                <option value="fixed">Fixed date range</option>
              </select>
            </div>

            {timeMode === 'relative' ? (
              <div className="cd-field">
                <label>Rolling Window</label>
                <select
                  className="cd-select"
                  value={relativeRange}
                  onChange={(e) => setRelativeRange(e.target.value)}
                >
                  {RELATIVE_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </div>
            ) : (
              <>
                <div className="cd-field">
                  <label>Start Time (Local)</label>
                  <input
                    type="datetime-local"
                    className="cd-input"
                    value={startLocal}
                    onChange={(e) => setStartLocal(e.target.value)}
                  />
                </div>
                <div className="cd-field">
                  <label>End Time (Local)</label>
                  <input
                    type="datetime-local"
                    className="cd-input"
                    value={endLocal}
                    onChange={(e) => setEndLocal(e.target.value)}
                  />
                </div>
              </>
            )}

            <div className="cd-field">
              <label>Visibility</label>
              <select
                className="cd-select"
                value={isAdmin ? visibility : 'private'}
                onChange={(e) => setVisibility(e.target.value)}
                disabled={!isAdmin}
              >
                <option value="private">Private (only me)</option>
                <option value="shared" disabled={!isAdmin}>
                  Shared SOC (admins only)
                </option>
              </select>
            </div>

            <div className="cd-field">
              <label>Recent Logs Limit (10–500)</label>
              <input
                type="number"
                min={10}
                max={500}
                className="cd-input"
                value={logLimit}
                onChange={(e) => setLogLimit(e.target.value)}
              />
            </div>
          </div>

          {error && (
            <div className="cd-alert-err" style={{ marginTop: 12 }}>
              {error}
            </div>
          )}

          <div className="cd-modal-foot">
            <button type="button" className="cd-btn" onClick={onClose} disabled={saving}>
              Cancel
            </button>
            <button type="submit" className="cd-btn cd-btn-primary" disabled={saving}>
              {saving ? 'Saving...' : mode === 'edit' ? 'Save Changes' : 'Create Dashboard'}
            </button>
          </div>
        </form>
      </div>
    </div>
  )
}