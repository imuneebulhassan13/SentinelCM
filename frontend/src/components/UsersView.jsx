import React, { useState } from 'react'

const INITIAL_USER_FORM = {
  username: '',
  email: '',
  password: '',
  role: 'analyst',
  is_active: true,
}

export default function UsersView({
  apiFetch,
  apiUrl,
  currentUser,
  userRole,
  users,
  activeUsers,
  loading,
  error,
  notice,
  onRefresh,
  onSetNotice,
  onSetError,
  formatPST,
  timeAgo,
}) {
  const [showCreateModal, setShowCreateModal] = useState(false)
  const [form, setForm] = useState(INITIAL_USER_FORM)
  const [formError, setFormError] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [busyUser, setBusyUser] = useState('')

  const activeMap = {}
  for (const au of activeUsers || []) {
    if (au.username) activeMap[au.username] = au
  }

  const handleCreateUser = async (e) => {
    e.preventDefault()
    setFormError('')
    onSetNotice('')
    onSetError('')

    if (form.username.trim().length < 3) {
      setFormError('Username must be at least 3 characters.')
      return
    }
    if (form.password.length < 8) {
      setFormError('Password must be at least 8 characters.')
      return
    }

    setSubmitting(true)
    try {
      const res = await apiFetch(`${apiUrl}/auth/users`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: form.username.trim(),
          email: form.email.trim(),
          password: form.password,
          role: form.role,
          is_active: Boolean(form.is_active),
        }),
      })
      const data = await res.json().catch(() => ({}))
      if (!res.ok) {
        setFormError(data.detail || `Failed (${res.status})`)
        return
      }
      setShowCreateModal(false)
      setForm(INITIAL_USER_FORM)
      onSetNotice(`User "${data.username}" created with role ${data.role.toUpperCase()}.`)
      onRefresh()
    } catch (err) {
      setFormError(err.message)
    } finally {
      setSubmitting(false)
    }
  }

  const handleToggleActive = async (u) => {
    setBusyUser(u.username)
    onSetNotice('')
    onSetError('')
    try {
      const res = await apiFetch(`${apiUrl}/auth/users/${encodeURIComponent(u.username)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ is_active: !u.is_active }),
      })
      const data = await res.json().catch(() => ({}))
      if (!res.ok) {
        onSetError(data.detail || `Failed (${res.status})`)
        return
      }
      onSetNotice(`User "${u.username}" is now ${data.is_active ? 'ACTIVE' : 'DISABLED'}.`)
      onRefresh()
    } catch (err) {
      onSetError(err.message)
    } finally {
      setBusyUser('')
    }
  }

  const handleToggleRole = async (u) => {
    const nextRole = u.role === 'admin' ? 'analyst' : 'admin'
    if (!window.confirm(`Change "${u.username}" role to ${nextRole.toUpperCase()}?`)) return
    setBusyUser(u.username)
    onSetNotice('')
    onSetError('')
    try {
      const res = await apiFetch(`${apiUrl}/auth/users/${encodeURIComponent(u.username)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ role: nextRole }),
      })
      const data = await res.json().catch(() => ({}))
      if (!res.ok) {
        onSetError(data.detail || `Failed (${res.status})`)
        return
      }
      onSetNotice(`User "${u.username}" role updated to ${nextRole.toUpperCase()}.`)
      onRefresh()
    } catch (err) {
      onSetError(err.message)
    } finally {
      setBusyUser('')
    }
  }

  const handleDeleteUser = async (u) => {
    if (!window.confirm(`Permanently delete user "${u.username}"?`)) return
    setBusyUser(u.username)
    onSetNotice('')
    onSetError('')
    try {
      const res = await apiFetch(`${apiUrl}/auth/users/${encodeURIComponent(u.username)}`, {
        method: 'DELETE',
      })
      const data = await res.json().catch(() => ({}))
      if (!res.ok) {
        onSetError(data.detail || `Failed (${res.status})`)
        return
      }
      onSetNotice(`Deleted user "${u.username}".`)
      onRefresh()
    } catch (err) {
      onSetError(err.message)
    } finally {
      setBusyUser('')
    }
  }

  return (
    <section className="logs-page">
      <div className="page-header logs-header-flex">
        <div>
          <h2>Users &amp; Live Sessions</h2>
          <p>See who is actively accessing the SentinelCM frontend and manage user accounts</p>
        </div>
        <div className="header-actions">
          <button type="button" className="btn-refresh" onClick={onRefresh}>
            Refresh
          </button>
          {userRole === 'admin' && (
            <button
              type="button"
              className="btn-primary-rule"
              onClick={() => {
                setFormError('')
                setForm(INITIAL_USER_FORM)
                setShowCreateModal(true)
              }}
            >
              + Add User
            </button>
          )}
        </div>
      </div>

      {notice && <div className="status-banner ops-notice-ok">{notice}</div>}
      {error && <div className="status-banner error-banner">{error}</div>}

      {/* Live Active Frontend Users */}
      <div className="panel" style={{ marginBottom: 18, padding: 18 }}>
        <div className="ops-card-head" style={{ marginBottom: 12 }}>
          <h3 style={{ margin: 0 }}>
            Live Active Frontend Users ({activeUsers.length})
          </h3>
          <span className="rule-state-pill on">REAL-TIME</span>
        </div>

        {activeUsers.length === 0 ? (
          <div className="logs-empty ops-empty-sm">No active WebSocket sessions right now.</div>
        ) : (
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10 }}>
            {activeUsers.map((au) => (
              <div
                key={au.username}
                style={{
                  background: 'rgba(15, 23, 42, 0.85)',
                  border: '1px solid rgba(34, 197, 94, 0.4)',
                  borderRadius: 10,
                  padding: '10px 14px',
                  minWidth: 220,
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 4 }}>
                  <span
                    style={{
                      width: 8,
                      height: 8,
                      borderRadius: '50%',
                      background: '#22c55e',
                      display: 'inline-block',
                    }}
                  />
                  <strong style={{ color: '#f8fafc' }}>{au.username}</strong>
                  <span className="badge" style={{ marginLeft: 'auto' }}>
                    {String(au.role || 'analyst').toUpperCase()}
                  </span>
                </div>
                <div style={{ fontSize: 12, color: '#94a3b8' }}>
                  IP: {(au.ips || []).join(', ') || 'unknown'} · Tabs: {au.tabs || 1}
                </div>
                <div style={{ fontSize: 11, color: '#64748b', marginTop: 2 }}>
                  Since: {formatPST(au.connected_at)} ({timeAgo(au.connected_at)})
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Admin User Management Table */}
      {userRole === 'admin' && (
        <div className="logs-panel">
          <div className="logs-table">
            <div className="logs-table-header agents-table-grid-scored">
              <span>Username</span>
              <span>Email</span>
              <span>Role</span>
              <span>Live</span>
              <span>Account</span>
              <span>Last Login</span>
              <span>Actions</span>
            </div>
            {loading ? (
              <div className="logs-empty"><strong>Loading users...</strong></div>
            ) : users.length === 0 ? (
              <div className="logs-empty">No users found.</div>
            ) : (
              users.map((u) => {
                const isSelf = currentUser?.username === u.username
                const isLive = Boolean(activeMap[u.username])
                return (
                  <div className="logs-table-row agents-table-grid-scored" key={u.id || u.username}>
                    <span style={{ color: '#f8fafc', fontWeight: 600 }}>
                      {u.username} {isSelf ? '(You)' : ''}
                    </span>
                    <span className="log-agent" title={u.email}>{u.email}</span>
                    <span>
                      <span className="badge">{String(u.role || 'analyst').toUpperCase()}</span>
                    </span>
                    <span>
                      <strong className={`level-badge level-${isLive ? 'online' : 'offline'}`}>
                        {isLive ? 'Active' : 'Offline'}
                      </strong>
                    </span>
                    <span>
                      <strong className={`level-badge level-${u.is_active ? 'information' : 'error'}`}>
                        {u.is_active ? 'Enabled' : 'Disabled'}
                      </strong>
                    </span>
                    <span className="cell-stack">
                      <span className="log-timestamp">
                        {u.last_login ? formatPST(u.last_login) : 'Never'}
                      </span>
                      {u.last_login && <span className="cell-sub">{timeAgo(u.last_login)}</span>}
                    </span>
                    <span style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                      {!isSelf ? (
                        <>
                          <button
                            type="button"
                            className="btn-refresh"
                            style={{ padding: '4px 8px', fontSize: 11 }}
                            disabled={busyUser === u.username}
                            onClick={() => handleToggleRole(u)}
                          >
                            Role
                          </button>
                          <button
                            type="button"
                            className={`btn-toggle-rule ${u.is_active ? 'disable' : 'enable'}`}
                            style={{ padding: '4px 8px', fontSize: 11 }}
                            disabled={busyUser === u.username}
                            onClick={() => handleToggleActive(u)}
                          >
                            {u.is_active ? 'Disable' : 'Enable'}
                          </button>
                          <button
                            type="button"
                            className="btn-delete-rule"
                            style={{ padding: '4px 8px', fontSize: 11 }}
                            disabled={busyUser === u.username}
                            onClick={() => handleDeleteUser(u)}
                          >
                            Delete
                          </button>
                        </>
                      ) : (
                        <span style={{ color: '#64748b', fontSize: 12 }}>Current Admin</span>
                      )}
                    </span>
                  </div>
                )
              })
            )}
          </div>
        </div>
      )}

      {/* Create User Modal */}
      {showCreateModal && (
        <div
          className="modal-overlay"
          onClick={() => {
            if (!submitting) setShowCreateModal(false)
          }}
        >
          <div className="modal-card rule-modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Create New User Account</h3>
              <button
                type="button"
                className="modal-close"
                disabled={submitting}
                onClick={() => setShowCreateModal(false)}
              >
                ×
              </button>
            </div>
            <form className="modal-body rule-form" onSubmit={handleCreateUser}>
              {formError && <div className="status-banner error-banner">{formError}</div>}

              <div className="rule-form-grid">
                <div className="rule-field">
                  <label>Username *</label>
                  <input
                    type="text"
                    required
                    minLength={3}
                    placeholder="e.g., soc_analyst1"
                    value={form.username}
                    onChange={(e) => setForm({ ...form, username: e.target.value })}
                  />
                </div>

                <div className="rule-field">
                  <label>Role</label>
                  <select
                    value={form.role}
                    onChange={(e) => setForm({ ...form, role: e.target.value })}
                  >
                    <option value="analyst">Analyst (Read-only)</option>
                    <option value="admin">Admin (Full Access)</option>
                  </select>
                </div>

                <div className="rule-field rule-field-full">
                  <label>Email *</label>
                  <input
                    type="email"
                    required
                    placeholder="analyst@sentinelcm.local"
                    value={form.email}
                    onChange={(e) => setForm({ ...form, email: e.target.value })}
                  />
                </div>

                <div className="rule-field rule-field-full">
                  <label>Temporary Password * (min 8 chars)</label>
                  <input
                    type="password"
                    required
                    minLength={8}
                    placeholder="Enter strong password"
                    value={form.password}
                    onChange={(e) => setForm({ ...form, password: e.target.value })}
                  />
                </div>

                <div className="rule-field rule-checkbox-row">
                  <label>
                    <input
                      type="checkbox"
                      checked={form.is_active}
                      onChange={(e) => setForm({ ...form, is_active: e.target.checked })}
                    />{' '}
                    Account active immediately
                  </label>
                </div>
              </div>

              <div className="rule-form-actions">
                <button
                  type="button"
                  className="btn-refresh"
                  disabled={submitting}
                  onClick={() => setShowCreateModal(false)}
                >
                  Cancel
                </button>
                <button type="submit" className="btn-primary-rule" disabled={submitting}>
                  {submitting ? 'Creating...' : 'Create User'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </section>
  )
}