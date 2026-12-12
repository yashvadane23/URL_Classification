import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  Ban,
  Download,
  Flag,
  Globe,
  Lock,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import { apiRequest, downloadAuthenticatedFile } from '../lib/api';
import { GlassCard, PageHeader, SilverButton, StatTile, VerdictBadge } from '../components/GlassUI';

export const SingleAnalyzerPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const [urlInput, setUrlInput] = useState('');
  const [useCache, setUseCache] = useState(true);
  const [liveNetwork, setLiveNetwork] = useState(true);
  const [loading, setLoading] = useState(false);
  const [scan, setScan] = useState<any>(null);
  const [activeTab, setActiveTab] = useState<'overview' | 'vendors' | 'network' | 'classification'>('overview');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  useEffect(() => {
    const scanId = searchParams.get('scanId');
    if (scanId) {
      setLoading(true);
      apiRequest(`/scans/${scanId}`)
        .then((res) => {
          setScan(res);
          setUrlInput(res.normalized_url || '');
        })
        .catch((err) => setError(err.message))
        .finally(() => setLoading(false));
    }
  }, [searchParams]);

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!urlInput.trim()) return;
    setLoading(true);
    setError('');
    setNotice('');
    try {
      const res = await apiRequest('/scans', {
        method: 'POST',
        body: JSON.stringify({
          url: urlInput.trim(),
          use_cache: useCache,
          run_live_network: liveNetwork,
        }),
      });
      setScan(res);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleFastLookup = async () => {
    if (!urlInput.trim()) return;
    setError('');
    setNotice('');
    try {
      const res = await apiRequest(`/scans/lookup?url=${encodeURIComponent(urlInput.trim())}`);
      if (res.found) {
        setScan(res);
        setNotice(`Cache hit returned in ${res.lookup_ms} ms`);
      } else {
        setNotice('URL not present in reputation cache yet. Run a full scan.');
      }
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleExportReport = async (fmt: 'pdf' | 'xlsx' | 'csv' | 'json') => {
    if (!scan?.id) return;
    try {
      const rep = await apiRequest('/reports/generate', {
        method: 'POST',
        body: JSON.stringify({
          title: `URL Investigation - ${scan.domain_name}`,
          scope: 'individual',
          format: fmt,
          scan_id: scan.id,
        }),
      });
      await downloadAuthenticatedFile(`/reports/${rep.id}/download`, `aegis_scan_${scan.id}.${fmt}`);
      setNotice(`Exported ${fmt.toUpperCase()} report (#${rep.id})`);
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleBlockDomain = async () => {
    if (!scan?.domain_name) return;
    setError('');
    try {
      await apiRequest('/blocking/blocklist', {
        method: 'POST',
        body: JSON.stringify({
          pattern: scan.domain_name,
          entry_type: 'domain',
          category_tag: scan.primary_category?.category_name || 'malicious',
          reason: `Blocked from scan #${scan.id}`,
        }),
      });
      setScan({
        ...scan,
        is_blocked: true,
        block_reason: `Matched blocklist (${scan.domain_name}): Blocked from scan #${scan.id}`,
      });
      setNotice(`Added ${scan.domain_name} to active blocklist.`);
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleReportFalsePositive = async () => {
    if (!scan) return;
    try {
      await apiRequest('/blocking/false-positives', {
        method: 'POST',
        body: JSON.stringify({
          url: scan.normalized_url,
          scan_id: scan.id,
          reason: 'Analyst flagged scan verdict for false-positive review',
        }),
      });
      setNotice('Submitted false-positive review request to Blocking Management.');
    } catch (err: any) {
      setError(err.message);
    }
  };

  const vs = scan?.result?.vendor_summary || {};
  const di = scan?.domain_intelligence || {};
  const ssl = di?.ssl_info || {};

  return (
    <div className="space-y-6">
      <PageHeader
        title="Single URL Analyzer"
        subtitle="Deep multi-engine threat inspection, SSRF-safe HTTP/redirect tracing, DNS/SSL forensics, 150-category classification, and worldwide vendor comparison."
      />

      <GlassCard ornate className="p-5">
        <form onSubmit={handleAnalyze} className="space-y-3">
          <div className="flex flex-col md:flex-row gap-3">
            <div className="relative flex-1">
              <Search className="w-4 h-4 text-[#9F96B8] absolute left-4 top-3.5" />
              <input
                type="text"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                placeholder="https://example.com/login"
                className="glass-input w-full rounded-xl pl-11 pr-4 py-3 text-sm"
              />
            </div>
            <SilverButton type="button" variant="ghost" onClick={handleFastLookup}>
              <Zap className="w-4 h-4" /> Cached Lookup
            </SilverButton>
            <SilverButton type="submit" disabled={loading}>
              {loading ? 'Scanning...' : 'Analyze URL'}
            </SilverButton>
          </div>

          <div className="flex flex-wrap items-center gap-6 text-xs text-[#C4B5FD]">
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input type="checkbox" checked={useCache} onChange={(e) => setUseCache(e.target.checked)} />
              Use Reputation Cache
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input type="checkbox" checked={liveNetwork} onChange={(e) => setLiveNetwork(e.target.checked)} />
              Live DNS, TLS & SSRF-Safe Metadata Inspection
            </label>
          </div>
        </form>
      </GlassCard>

      {error && <div className="p-3 rounded-xl bg-[#C75B65]/15 border border-[#C75B65]/40 text-sm">{error}</div>}
      {notice && <div className="p-3 rounded-xl bg-[#91B9A0]/15 border border-[#91B9A0]/35 text-sm">{notice}</div>}

      {scan && (
        <div className="space-y-5">
          {/* Result Header & Quick Actions */}
          <GlassCard className="p-5">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2.5 mb-1.5">
                  <VerdictBadge verdict={scan.verdict_status} />
                  <span className="text-xs px-2.5 py-0.5 rounded-full bg-white/[0.05] border border-[#8B5CF6]/20 text-[#C4B5FD]">
                    {scan.risk_level}
                  </span>
                  <span className="text-xs text-[#9F96B8]">
                    {scan.cache_hit ? `Cached (${scan.lookup_ms ?? 1} ms)` : `Live Scan (${scan.scan_duration_ms} ms)`}
                  </span>
                </div>
                <div className="text-base md:text-lg font-semibold text-[#F1EDFF] break-all">{scan.normalized_url}</div>
                <div className="text-xs text-[#9F96B8] mt-1">
                  Domain: <span className="text-[#C4B5FD]">{scan.domain_name}</span> • IP:{' '}
                  <span className="text-[#C4B5FD]">{scan.resolved_ip || 'Unresolved'}</span> • Primary Category:{' '}
                  <span className="text-[#F1EDFF]">{scan.primary_category?.category_name || 'Unknown'}</span>
                </div>
              </div>

              <div className="flex flex-wrap gap-2">
                <SilverButton variant="danger" onClick={handleBlockDomain}>
                  <Ban className="w-4 h-4" /> Block Domain
                </SilverButton>
                <SilverButton variant="ghost" onClick={handleReportFalsePositive}>
                  <Flag className="w-4 h-4" /> Report FP
                </SilverButton>
                {(['pdf', 'xlsx', 'csv', 'json'] as const).map((fmt) => (
                  <SilverButton key={fmt} variant="ghost" onClick={() => handleExportReport(fmt)}>
                    <Download className="w-3.5 h-3.5" /> {fmt.toUpperCase()}
                  </SilverButton>
                ))}
              </div>
            </div>
          </GlassCard>

          {/* Metrics Strip */}
          <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
            <StatTile
              label="Risk Score"
              value={`${scan.risk_score} / 100`}
              tone={scan.risk_score >= 50 ? 'crimson' : scan.risk_score < 20 && scan.verdict_status === 'safe' ? 'sage' : 'neutral'}
            />
            <StatTile label="Confidence" value={`${scan.confidence_score}%`} />
            <StatTile label="Completeness" value={`${scan.analysis_completeness}%`} />
            <StatTile label="Vendor Agreement" value={`${vs.vendor_agreement_pct ?? 0}%`} hint={`${vs.total_vendors_checked ?? 0} checked / ${vs.total_unavailable ?? 0} unavailable`} />
            <StatTile
              label="Blocking Policy"
              value={scan.is_blocked ? 'Blocked' : 'Permitted'}
              tone={scan.is_blocked ? 'crimson' : 'sage'}
              hint={scan.block_reason || 'No blocking rule triggered'}
            />
          </div>

          {/* Sub-tabs */}
          <div className="flex flex-wrap gap-2">
            {[
              { id: 'overview', label: 'Risk & Threat Indicators' },
              { id: 'vendors', label: `Vendor Comparison (${scan.vendor_comparison?.length || 0})` },
              { id: 'classification', label: `150-Category Evidence (${scan.classifications?.length || 0})` },
              { id: 'network', label: 'Domain, DNS, SSL & Redirects' },
            ].map((t) => (
              <button
                key={t.id}
                onClick={() => setActiveTab(t.id as any)}
                className={`px-4 py-2 rounded-xl text-xs font-medium border transition ${
                  activeTab === t.id
                    ? 'bg-[#C4B5FD]/20 text-[#F1EDFF] border-[#C4B5FD]/35'
                    : 'bg-white/[0.03] text-[#9F96B8] border-[#8B5CF6]/20 hover:text-[#F1EDFF]'
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>

          {activeTab === 'overview' && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
              <GlassCard className="p-5">
                <h3 className="font-editorial text-base font-semibold text-[#F1EDFF] mb-3">Risk Score Justification</h3>
                <ul className="space-y-2 text-sm text-[#C4B5FD]">
                  {(scan.result?.risk_reasons || []).map((r: string, i: number) => (
                    <li key={i} className="flex items-start gap-2.5 p-2.5 rounded-xl bg-white/[0.03] border border-[#8B5CF6]/20">
                      <ShieldAlert className="w-4 h-4 text-[#C4B5FD] shrink-0 mt-0.5" />
                      <span>{r}</span>
                    </li>
                  ))}
                </ul>
              </GlassCard>

              <GlassCard className="p-5 space-y-4">
                <h3 className="font-editorial text-base font-semibold text-[#F1EDFF]">Specialized Detection Signals</h3>
                <div>
                  <div className="text-xs uppercase text-[#9F96B8] mb-1">Phishing & Brand Indicators</div>
                  <div className="text-sm text-[#C4B5FD]">
                    {scan.result?.phishing_indicators?.length
                      ? scan.result.phishing_indicators.join(' • ')
                      : 'None observed'}
                  </div>
                </div>
                <div>
                  <div className="text-xs uppercase text-[#9F96B8] mb-1">Malware & IOC Indicators</div>
                  <div className="text-sm text-[#C4B5FD]">
                    {scan.result?.malware_indicators?.length
                      ? scan.result.malware_indicators.join(' • ')
                      : 'None observed'}
                  </div>
                </div>
                <div>
                  <div className="text-xs uppercase text-[#9F96B8] mb-1">Adult / Restricted Content Signals</div>
                  <div className="text-sm text-[#C4B5FD]">
                    {scan.result?.adult_indicators?.length
                      ? scan.result.adult_indicators.join(' • ')
                      : 'None observed'}
                  </div>
                </div>
                <div>
                  <div className="text-xs uppercase text-[#9F96B8] mb-1">Fetched Metadata</div>
                  <div className="text-xs text-[#9F96B8]">
                    HTTP {scan.result?.http_status ?? 'N/A'} • Title: {scan.result?.page_title || 'Unavailable'}
                  </div>
                </div>
              </GlassCard>
            </div>
          )}

          {activeTab === 'vendors' && (
            <GlassCard className="p-5">
              <div className="flex flex-wrap items-center justify-between gap-3 mb-4 text-xs text-[#C4B5FD]">
                <div>
                  Checked: <strong>{vs.total_vendors_checked ?? 0}</strong> • Malicious:{' '}
                  <strong className="text-[#C75B65]">{vs.total_malicious ?? 0}</strong> • Suspicious:{' '}
                  <strong>{vs.total_suspicious ?? 0}</strong> • Clean:{' '}
                  <strong className="text-[#91B9A0]">{vs.total_clean ?? 0}</strong> • Unavailable:{' '}
                  <strong>{vs.total_unavailable ?? 0}</strong>
                </div>
                <div className="text-[#9F96B8]">Unavailable vendors never count as Clean.</div>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-sm text-left">
                  <thead className="text-xs uppercase text-[#9F96B8] border-b border-[#8B5CF6]/20">
                    <tr>
                      <th className="py-2 pr-3">Vendor</th>
                      <th className="py-2 pr-3">Category</th>
                      <th className="py-2 pr-3">Verdict</th>
                      <th className="py-2 pr-3">Confidence</th>
                      <th className="py-2 pr-3">Details</th>
                      <th className="py-2 pr-3">Latency</th>
                      <th className="py-2 pr-3">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/[0.06]">
                    {(scan.vendor_comparison || []).map((v: any) => (
                      <tr key={v.vendor_id}>
                        <td className="py-2.5 pr-3 font-medium text-[#F1EDFF]">{v.vendor_name}</td>
                        <td className="py-2.5 pr-3 text-xs text-[#9F96B8]">{v.vendor_category}</td>
                        <td className="py-2.5 pr-3"><VerdictBadge verdict={v.verdict} /></td>
                        <td className="py-2.5 pr-3 text-[#C4B5FD]">{v.confidence}%</td>
                        <td className="py-2.5 pr-3 text-xs text-[#C4B5FD] max-w-md">{v.detection_details}</td>
                        <td className="py-2.5 pr-3 text-xs text-[#9F96B8]">{v.response_time_ms} ms</td>
                        <td className="py-2.5 pr-3 text-xs text-[#9F96B8]">{v.integration_status}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </GlassCard>
          )}

          {activeTab === 'classification' && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {(scan.classifications || []).map((cls: any) => (
                <GlassCard key={cls.category_id} className="p-4">
                  <div className="flex items-center justify-between mb-2">
                    <div>
                      <span className="text-xs text-[#9F96B8]">#{cls.category_id} • {cls.group_name}</span>
                      <h4 className="text-base font-semibold text-[#F1EDFF]">{cls.category_name}</h4>
                    </div>
                    <div className="text-right">
                      <span className="text-xs px-2 py-0.5 rounded-full bg-white/[0.06] border border-[#8B5CF6]/30">
                        {cls.is_primary ? 'Primary' : 'Secondary'} • {cls.confidence}%
                      </span>
                    </div>
                  </div>
                  <div className="space-y-1.5 mt-3">
                    {(cls.evidence || []).map((ev: any, idx: number) => (
                      <div key={idx} className="text-xs p-2 rounded-lg bg-white/[0.03] border border-[#8B5CF6]/20 text-[#C4B5FD]">
                        <strong className="text-[#F1EDFF]">[{ev.evidence_type}]</strong> {ev.signal} ({ev.source})
                      </div>
                    ))}
                  </div>
                </GlassCard>
              ))}
            </div>
          )}

          {activeTab === 'network' && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
              <GlassCard className="p-5 space-y-3 text-sm">
                <h3 className="font-editorial text-base font-semibold text-[#F1EDFF] flex items-center gap-2">
                  <Globe className="w-4 h-4" /> Domain & IP Intelligence
                </h3>
                <div className="grid grid-cols-2 gap-2 text-xs">
                  <div className="p-2.5 rounded-xl bg-white/[0.03] border border-[#8B5CF6]/20">
                    <div className="text-[#9F96B8]">Registrar</div>
                    <div className="text-[#F1EDFF] mt-0.5">{di.registrar || 'Unavailable'}</div>
                  </div>
                  <div className="p-2.5 rounded-xl bg-white/[0.03] border border-[#8B5CF6]/20">
                    <div className="text-[#9F96B8]">Domain Age</div>
                    <div className="text-[#F1EDFF] mt-0.5">{di.domain_age_days != null ? `${di.domain_age_days} days` : 'Unavailable'}</div>
                  </div>
                  <div className="p-2.5 rounded-xl bg-white/[0.03] border border-[#8B5CF6]/20">
                    <div className="text-[#9F96B8]">ASN / Organization</div>
                    <div className="text-[#F1EDFF] mt-0.5">{scan.ip_intelligence?.as_org || 'Unavailable'}</div>
                  </div>
                  <div className="p-2.5 rounded-xl bg-white/[0.03] border border-[#8B5CF6]/20">
                    <div className="text-[#9F96B8]">Location</div>
                    <div className="text-[#F1EDFF] mt-0.5">
                      {scan.ip_intelligence?.country_code ? `${scan.ip_intelligence.city || ''} ${scan.ip_intelligence.country_code}` : 'Unavailable'}
                    </div>
                  </div>
                </div>
                <div>
                  <div className="text-xs uppercase text-[#9F96B8] mb-1.5">DNS Records</div>
                  <div className="max-h-44 overflow-y-auto space-y-1 text-xs font-mono">
                    {(di.dns_records || []).map((r: any, idx: number) => (
                      <div key={idx} className="flex justify-between p-1.5 rounded bg-white/[0.02] border border-white/[0.06]">
                        <span className="text-[#91B9A0]">{r.record_type}</span>
                        <span className="text-[#C4B5FD] truncate ml-2">{r.value}</span>
                      </div>
                    ))}
                    {!di.dns_records?.length && <div className="text-[#9F96B8]">No DNS records resolved.</div>}
                  </div>
                </div>
              </GlassCard>

              <GlassCard className="p-5 space-y-4 text-sm">
                <h3 className="font-editorial text-base font-semibold text-[#F1EDFF] flex items-center gap-2">
                  <Lock className="w-4 h-4" /> SSL/TLS & Redirect Chain
                </h3>
                <div className="p-3 rounded-xl bg-white/[0.03] border border-[#8B5CF6]/20 text-xs space-y-1">
                  <div>HTTPS Enabled: <strong>{ssl.has_https ? 'Yes' : 'No'}</strong> • Valid: <strong>{ssl.is_valid ? 'Yes' : 'No'}</strong></div>
                  <div>Issuer: {ssl.issuer || 'N/A'}</div>
                  <div>TLS Version: {ssl.tls_version || 'N/A'} • Days Remaining: {ssl.days_remaining ?? 'N/A'}</div>
                  {ssl.error_message && <div className="text-[#C75B65]">{ssl.error_message}</div>}
                </div>
                <div>
                  <div className="text-xs uppercase text-[#9F96B8] mb-1.5">Redirect Chain (Final: {scan.result?.final_url})</div>
                  <div className="space-y-1.5 text-xs">
                    {(scan.result?.redirect_chain || []).map((hop: any, idx: number) => (
                      <div key={idx} className="p-2 rounded-lg bg-white/[0.03] border border-[#8B5CF6]/20">
                        <span className="text-[#C4B5FD] font-semibold">Hop {hop.hop} [{hop.status_code}]</span>{' '}
                        <span className="text-[#9F96B8] break-all">{hop.url}</span>
                      </div>
                    ))}
                    {!scan.result?.redirect_chain?.length && (
                      <div className="text-[#9F96B8] text-xs">{scan.result?.fetch_error || 'No HTTP hops recorded.'}</div>
                    )}
                  </div>
                </div>
              </GlassCard>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
