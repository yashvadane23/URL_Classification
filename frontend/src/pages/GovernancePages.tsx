import React, { useCallback, useEffect, useState } from 'react';
import { RefreshCw, Save, Trash2 } from 'lucide-react';
import { apiRequest } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import { GlassCard, PageHeader, SilverButton, StatTile, VerdictBadge } from '../components/GlassUI';

export const ApiManagementPage: React.FC = () => {
  const [integrations, setIntegrations] = useState<any[]>([]);
  const [name, setName] = useState('');
  const [itype, setItype] = useState('webhook');
  const [endpoint, setEndpoint] = useState('');
  const [token, setToken] = useState('');
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    try {
      setIntegrations(await apiRequest('/admin/api-integrations'));
    } catch (err: any) {
      setError(err.message);
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiRequest('/admin/api-integrations', {
        method: 'POST',
        body: JSON.stringify({ name, integration_type: itype, endpoint_url: endpoint, token, is_enabled: true }),
      });
      setName(''); setEndpoint(''); setToken('');
      setNotice('Encrypted API integration saved.');
      load();
    } catch (err: any) { setError(err.message); }
  };

  const handleFlushCache = async () => {
    try {
      const res = await apiRequest('/admin/cache/flush', { method: 'POST' });
      setNotice(`Cache cleared (${res.keys_removed} keys removed).`);
    } catch (err: any) { setError(err.message); }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="API & Cache Management"
        subtitle="Manage encrypted external SIEM/webhook/enforcement endpoints and flush cached URL reputation entries."
        actions={<SilverButton variant="ghost" onClick={handleFlushCache}><Trash2 className="w-4 h-4" /> Flush Reputation Cache</SilverButton>}
      />
      {error && <div className="p-3 rounded-xl bg-[#C75B65]/15 border border-[#C75B65]/40 text-sm">{error}</div>}
      {notice && <div className="p-3 rounded-xl bg-[#91B9A0]/15 border border-[#91B9A0]/35 text-sm">{notice}</div>}

      <GlassCard className="p-5">
        <h2 className="font-editorial text-base font-semibold text-[#F1EDFF] mb-3">Register External API / Enforcement Gateway</h2>
        <form onSubmit={handleSave} className="grid grid-cols-1 md:grid-cols-5 gap-3">
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Integration name" className="glass-input rounded-xl px-3 py-2 text-sm" required />
          <select value={itype} onChange={(e) => setItype(e.target.value)} className="glass-input rounded-xl px-3 py-2 text-sm">
            <option value="webhook">Webhook</option>
            <option value="siem">SIEM</option>
            <option value="dns_resolver">DNS Resolver</option>
            <option value="enforcement_gateway">Enforcement Gateway</option>
          </select>
          <input value={endpoint} onChange={(e) => setEndpoint(e.target.value)} placeholder="https://gateway.example.com" className="glass-input rounded-xl px-3 py-2 text-sm" required />
          <input type="password" value={token} onChange={(e) => setToken(e.target.value)} placeholder="Bearer Token (Encrypted)" className="glass-input rounded-xl px-3 py-2 text-sm" />
          <SilverButton type="submit"><Save className="w-4 h-4" /> Save</SilverButton>
        </form>
      </GlassCard>

      <GlassCard className="p-5">
        <h3 className="font-editorial text-base font-semibold text-[#F1EDFF] mb-3">Configured API Integrations</h3>
        <div className="space-y-2 text-xs">
          {integrations.map((i) => (
            <div key={i.id} className="p-3 rounded-xl bg-white/[0.03] border border-[#8B5CF6]/20 flex justify-between items-center">
              <div>
                <div className="font-semibold text-[#F1EDFF]">{i.name} ({i.integration_type})</div>
                <div className="text-[#9F96B8]">{i.endpoint_url} • Token: {i.masked_token || 'None'}</div>
              </div>
              <VerdictBadge verdict={i.is_enabled ? 'Clean' : 'Not Configured'} />
            </div>
          ))}
          {!integrations.length && <div className="text-[#9F96B8]">No custom external webhooks or enforcement gateways configured yet.</div>}
        </div>
      </GlassCard>
    </div>
  );
};

export const SystemHealthPage: React.FC = () => {
  const [health, setHealth] = useState<any>(null);
  const [error, setError] = useState('');
  const load = useCallback(async () => {
    try {
      setHealth(await apiRequest('/health'));
      setError('');
    } catch (err: any) {
      setError(err.message);
    }
  }, []);
  useEffect(() => {
    load();
    const id = setInterval(load, 8000);
    return () => clearInterval(id);
  }, [load]);

  return (
    <div className="space-y-6">
      <PageHeader
        title="System Health Monitor"
        subtitle="Live infrastructure telemetry for PostgreSQL/SQLite persistence, Redis cache, Celery/async workers, CPU, RAM, and disk storage."
        actions={<SilverButton variant="ghost" onClick={load}><RefreshCw className="w-4 h-4" /> Probe Now</SilverButton>}
      />
      {error && <div className="p-3 rounded-xl bg-[#C75B65]/15 border border-[#C75B65]/40 text-sm">{error}</div>}
      {health && (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
          <StatTile label="Backend API" value={health.backend?.status} tone="sage" hint={`Version ${health.version}`} />
          <StatTile label={`Database (${health.database?.dialect})`} value={health.database?.status} tone={health.database?.connected ? 'sage' : 'crimson'} />
          <StatTile label={`Cache (${health.redis?.mode})`} value={health.redis?.status} tone={health.redis?.connected ? 'sage' : 'neutral'} hint={health.redis?.error || health.redis?.used_memory_human} />
          <StatTile label="Worker Queue" value={health.worker_queue?.status} hint={`${health.worker_queue?.active_jobs ?? 0} active jobs`} />
          <StatTile label="CPU Usage" value={`${health.storage?.cpu_percent}%`} />
          <StatTile label="Memory Usage" value={`${health.storage?.memory_used_pct}%`} />
          <StatTile label="Disk Usage" value={`${health.storage?.disk_used_pct}%`} hint={`${health.storage?.disk_total_gb} GB total`} />
          <StatTile label="Data Dir Size" value={`${((health.storage?.data_dir_bytes || 0) / 1024).toFixed(1)} KB`} />
        </div>
      )}
    </div>
  );
};

export const SettingsAndLimitsPage: React.FC<{ mode: 'limits' | 'settings' }> = ({ mode }) => {
  const { user } = useAuth();
  const [settings, setSettings] = useState<any[]>([]);
  const [edits, setEdits] = useState<Record<string, string>>({});
  const [sessions, setSessions] = useState<any[]>([]);
  const [myLogins, setMyLogins] = useState<any[]>([]);
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    try {
      const rows = await apiRequest('/admin/settings');
      setSettings(rows);
      const map: Record<string, string> = {};
      rows.forEach((r: any) => { map[r.key] = String(r.value); });
      setEdits(map);
      if (mode === 'settings') {
        const [sess, hist] = await Promise.all([
          apiRequest('/auth/sessions'),
          apiRequest('/auth/login-history'),
        ]);
        setSessions(sess);
        setMyLogins(hist);
      }
    } catch (err: any) {
      setError(err.message);
    }
  }, [mode]);

  useEffect(() => { load(); }, [load]);

  const handleRevokeSession = async (sessionId: number) => {
    try {
      await apiRequest(`/auth/sessions/${sessionId}/revoke`, { method: 'POST' });
      setNotice(`Session #${sessionId} revoked.`);
      load();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleSave = async (key: string) => {
    setError(''); setNotice('');
    try {
      let parsed: any = edits[key];
      if (parsed === 'true') parsed = true;
      else if (parsed === 'false') parsed = false;
      else if (!isNaN(Number(parsed)) && parsed.trim() !== '') parsed = Number(parsed);
      await apiRequest(`/admin/settings/${key}`, {
        method: 'PUT',
        body: JSON.stringify({ value: parsed }),
      });
      setNotice(`Updated '${key}'`);
      load();
    } catch (err: any) { setError(err.message); }
  };

  const filtered = settings.filter((s) => (mode === 'limits' ? ['limits', 'performance', 'blocking'].includes(s.category) : true));

  return (
    <div className="space-y-6">
      <PageHeader
        title={mode === 'limits' ? 'Rules & Limits Management' : 'Application Settings'}
        subtitle="Configure bulk row thresholds, upload byte limits, cache TTLs, live network inspection, and auto-blocking score parameters."
      />
      {error && <div className="p-3 rounded-xl bg-[#C75B65]/15 border border-[#C75B65]/40 text-sm">{error}</div>}
      {notice && <div className="p-3 rounded-xl bg-[#91B9A0]/15 border border-[#91B9A0]/35 text-sm">{notice}</div>}
      <GlassCard className="p-5 space-y-3">
        {filtered.map((s) => (
          <div key={s.key} className="p-3 rounded-xl bg-white/[0.03] border border-[#8B5CF6]/20 flex flex-col md:flex-row md:items-center justify-between gap-3">
            <div>
              <div className="text-sm font-semibold text-[#F1EDFF]">{s.key}</div>
              <div className="text-xs text-[#9F96B8]">{s.description} ({s.category})</div>
            </div>
            <div className="flex items-center gap-2">
              <input
                value={edits[s.key] ?? ''}
                onChange={(e) => setEdits({ ...edits, [s.key]: e.target.value })}
                disabled={user?.role !== 'admin'}
                className="glass-input rounded-xl px-3 py-1.5 text-sm w-40"
              />
              {user?.role === 'admin' && (
                <SilverButton variant="ghost" className="py-1.5 text-xs" onClick={() => handleSave(s.key)}>
                  Save
                </SilverButton>
              )}
            </div>
          </div>
        ))}
      </GlassCard>

      {mode === 'settings' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          <GlassCard className="p-5">
            <h3 className="font-editorial text-base font-semibold text-[#F1EDFF] mb-3">Active Account Sessions</h3>
            <div className="space-y-2 max-h-64 overflow-y-auto text-xs">
              {sessions.map((s) => (
                <div key={s.id} className="p-2.5 rounded-xl bg-white/[0.03] border border-[#8B5CF6]/20 flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="text-[#F1EDFF] truncate">{s.ip_address} • {s.user_agent || 'Browser Session'}</div>
                    <div className="text-[#9F96B8]">Status: {s.is_revoked ? 'Revoked' : 'Active'}</div>
                  </div>
                  {!s.is_revoked && (
                    <SilverButton variant="danger" className="py-1 px-2.5 text-xs" onClick={() => handleRevokeSession(s.id)}>
                      Revoke
                    </SilverButton>
                  )}
                </div>
              ))}
              {!sessions.length && <div className="text-[#9F96B8]">No sessions recorded.</div>}
            </div>
          </GlassCard>

          <GlassCard className="p-5">
            <h3 className="font-editorial text-base font-semibold text-[#F1EDFF] mb-3">My Login History</h3>
            <div className="space-y-2 max-h-64 overflow-y-auto text-xs">
              {myLogins.map((l) => (
                <div key={l.id} className="p-2.5 rounded-xl bg-white/[0.03] border border-[#8B5CF6]/20 flex justify-between items-center">
                  <div>
                    <div className="text-[#F1EDFF]">{l.ip_address} • {l.failure_reason || 'Authenticated'}</div>
                    <div className="text-[#9F96B8]">{l.created_at}</div>
                  </div>
                  <VerdictBadge verdict={l.success ? 'Clean' : 'Malicious'} />
                </div>
              ))}
              {!myLogins.length && <div className="text-[#9F96B8]">No login events yet.</div>}
            </div>
          </GlassCard>
        </div>
      )}
    </div>
  );
};

export const UsersPage: React.FC = () => {
  const [users, setUsers] = useState<any[]>([]);
  const [roles, setRoles] = useState<any[]>([]);
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    try {
      const [u, r] = await Promise.all([apiRequest('/admin/users'), apiRequest('/admin/roles')]);
      setUsers(u); setRoles(r);
    } catch (err: any) { setError(err.message); }
  }, []);

  useEffect(() => { load(); }, [load]);

  const handleUpdate = async (id: number, patch: any) => {
    try {
      await apiRequest(`/admin/users/${id}`, { method: 'PATCH', body: JSON.stringify(patch) });
      load();
    } catch (err: any) { setError(err.message); }
  };

  return (
    <div className="space-y-6">
      <PageHeader title="User & Role Management" subtitle="Enterprise RBAC user directory, role assignments, and account activation controls." />
      {error && <div className="p-3 rounded-xl bg-[#C75B65]/15 border border-[#C75B65]/40 text-sm">{error}</div>}
      <GlassCard className="p-5">
        <div className="overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead className="text-xs uppercase text-[#9F96B8] border-b border-[#8B5CF6]/20">
              <tr>
                <th className="py-2 pr-3">User</th>
                <th className="py-2 pr-3">Email</th>
                <th className="py-2 pr-3">Role</th>
                <th className="py-2 pr-3">Verified</th>
                <th className="py-2">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {users.map((u) => (
                <tr key={u.id}>
                  <td className="py-2.5 pr-3 text-[#F1EDFF] font-medium">{u.full_name} (@{u.username})</td>
                  <td className="py-2.5 pr-3 text-[#C4B5FD]">{u.email}</td>
                  <td className="py-2.5 pr-3">
                    <select
                      value={u.role}
                      onChange={(e) => handleUpdate(u.id, { role_name: e.target.value })}
                      className="glass-input rounded-lg px-2 py-1 text-xs"
                    >
                      {roles.map((r) => <option key={r.id} value={r.name}>{r.name}</option>)}
                    </select>
                  </td>
                  <td className="py-2.5 pr-3 text-xs">{u.is_verified ? 'Verified' : 'Pending'}</td>
                  <td className="py-2.5">
                    <button
                      onClick={() => handleUpdate(u.id, { is_active: !u.is_active })}
                      className={`px-2.5 py-1 rounded-lg border text-xs ${u.is_active ? 'border-[#91B9A0]/40 text-[#91B9A0]' : 'border-[#C75B65]/40 text-[#C75B65]'}`}
                    >
                      {u.is_active ? 'Active' : 'Disabled'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </GlassCard>
    </div>
  );
};

export const AuditLogsPage: React.FC = () => {
  const [logs, setLogs] = useState<any[]>([]);
  const [logins, setLogins] = useState<any[]>([]);
  const [error, setError] = useState('');
  useEffect(() => {
    Promise.all([apiRequest('/admin/audit-logs'), apiRequest('/admin/login-history')])
      .then(([a, l]) => {
        setLogs(a);
        setLogins(l);
      })
      .catch((err: any) => setError(err.message || 'Failed to load audit logs'));
  }, []);

  return (
    <div className="space-y-6">
      <PageHeader title="System Audit Logs & Login History" subtitle="Immutable security audit trail across authentication, scans, vendor configs, and policy changes." />
      {error && <div className="p-3 rounded-xl bg-[#C75B65]/15 border border-[#C75B65]/40 text-sm">{error}</div>}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <GlassCard className="p-5">
          <h3 className="font-editorial text-base font-semibold text-[#F1EDFF] mb-3">Platform Audit Events</h3>
          <div className="space-y-1.5 max-h-[500px] overflow-y-auto text-xs">
            {logs.map((l) => (
              <div key={l.id} className="p-2.5 rounded-xl bg-white/[0.03] border border-[#8B5CF6]/20">
                <div className="flex justify-between font-medium text-[#F1EDFF]">
                  <span>{l.action}</span>
                  <span className="text-[#9F96B8]">{l.ip_address}</span>
                </div>
                <div className="text-[#9F96B8] mt-0.5">{l.actor_email} • {l.resource_type} #{l.resource_id}</div>
              </div>
            ))}
          </div>
        </GlassCard>

        <GlassCard className="p-5">
          <h3 className="font-editorial text-base font-semibold text-[#F1EDFF] mb-3">Authentication & Login History</h3>
          <div className="space-y-1.5 max-h-[500px] overflow-y-auto text-xs">
            {logins.map((l) => (
              <div key={l.id} className="p-2.5 rounded-xl bg-white/[0.03] border border-[#8B5CF6]/20 flex justify-between items-center">
                <div>
                  <div className="text-[#F1EDFF]">{l.email}</div>
                  <div className="text-[#9F96B8]">{l.ip_address} • {l.failure_reason || 'Authenticated'}</div>
                </div>
                <VerdictBadge verdict={l.success ? 'Clean' : 'Malicious'} />
              </div>
            ))}
          </div>
        </GlassCard>
      </div>
    </div>
  );
};
