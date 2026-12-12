import React, { useState } from 'react';
import { Globe, Lock, Network, Search } from 'lucide-react';
import { apiRequest } from '../lib/api';
import { GlassCard, PageHeader, SilverButton } from '../components/GlassUI';

export const DomainIPPage: React.FC = () => {
  const [domainInput, setDomainInput] = useState('');
  const [ipInput, setIpInput] = useState('');
  const [domainData, setDomainData] = useState<any>(null);
  const [ipData, setIpData] = useState<any>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const handleDomainInspect = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!domainInput.trim()) return;
    setLoading(true);
    setError('');
    try {
      const res = await apiRequest('/intelligence/domain', {
        method: 'POST',
        body: JSON.stringify({ domain: domainInput.trim() }),
      });
      setDomainData(res);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleIPInspect = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ipInput.trim()) return;
    setLoading(true);
    setError('');
    try {
      const res = await apiRequest('/intelligence/ip', {
        method: 'POST',
        body: JSON.stringify({ ip_address: ipInput.trim() }),
      });
      setIpData(res);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Domain, IP, DNS, SSL & Redirect Intelligence"
        subtitle="Dedicated network forensics for domain registration age, typosquatting, DNS records, X.509 SSL certificates, ASN geolocation, and SSRF-safe redirect chains."
      />

      {error && <div className="p-3 rounded-xl bg-[#C75B65]/15 border border-[#C75B65]/40 text-sm">{error}</div>}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <GlassCard className="p-5">
          <h2 className="font-editorial text-base font-semibold text-[#F1EDFF] mb-3 flex items-center gap-2">
            <Globe className="w-4 h-4" /> Domain, DNS, SSL & Redirect Analyzer
          </h2>
          <form onSubmit={handleDomainInspect} className="flex gap-2">
            <input
              type="text"
              value={domainInput}
              onChange={(e) => setDomainInput(e.target.value)}
              placeholder="https://github.com or microsoft.com"
              className="glass-input flex-1 rounded-xl px-3.5 py-2.5 text-sm"
            />
            <SilverButton type="submit" disabled={loading}>
              <Search className="w-4 h-4" /> Inspect
            </SilverButton>
          </form>

          {domainData && (
            <div className="mt-4 space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-2">
                <div className="p-2.5 rounded-xl bg-white/[0.03] border border-[#8B5CF6]/20">
                  <div className="text-[#9F96B8]">Domain / TLD</div>
                  <div className="text-[#F1EDFF] font-medium">{domainData.domain_name} (.{domainData.tld})</div>
                </div>
                <div className="p-2.5 rounded-xl bg-white/[0.03] border border-[#8B5CF6]/20">
                  <div className="text-[#9F96B8]">Registrar / Age</div>
                  <div className="text-[#F1EDFF]">
                    {domainData.rdap?.registrar || 'N/A'} ({domainData.rdap?.domain_age_days ?? 'N/A'}d)
                  </div>
                </div>
                <div className="p-2.5 rounded-xl bg-white/[0.03] border border-[#8B5CF6]/20">
                  <div className="text-[#9F96B8]">Homograph / Typosquat</div>
                  <div className="text-[#F1EDFF]">
                    {domainData.is_homograph ? 'Homograph! ' : ''}
                    {domainData.typosquat_target ? `Target: ${domainData.typosquat_target}` : 'None detected'}
                  </div>
                </div>
                <div className="p-2.5 rounded-xl bg-white/[0.03] border border-[#8B5CF6]/20">
                  <div className="text-[#9F96B8]">SSL/TLS Certificate</div>
                  <div className="text-[#F1EDFF]">
                    {domainData.ssl?.has_https ? (domainData.ssl.is_valid ? `Valid (${domainData.ssl.tls_version})` : 'Invalid') : 'No TLS'}
                  </div>
                </div>
              </div>

              <div className="p-3 rounded-xl bg-white/[0.03] border border-[#8B5CF6]/20">
                <div className="text-[#9F96B8] uppercase mb-1">DNS Records ({domainData.dns?.records?.length || 0})</div>
                <div className="max-h-36 overflow-y-auto space-y-1 font-mono">
                  {(domainData.dns?.records || []).map((r: any, i: number) => (
                    <div key={i} className="flex justify-between">
                      <span className="text-[#91B9A0]">{r.record_type}</span>
                      <span className="text-[#C4B5FD] truncate ml-3">{r.value}</span>
                    </div>
                  ))}
                </div>
              </div>

              <div className="p-3 rounded-xl bg-white/[0.03] border border-[#8B5CF6]/20">
                <div className="text-[#9F96B8] uppercase mb-1">Redirect Chain (Final: {domainData.redirect_analysis?.final_url})</div>
                {(domainData.redirect_analysis?.redirect_chain || []).map((h: any, i: number) => (
                  <div key={i} className="text-[#C4B5FD]">
                    Hop {h.hop}: [{h.status_code}] {h.url}
                  </div>
                ))}
                {domainData.redirect_analysis?.fetch_error && (
                  <div className="text-[#C75B65]">{domainData.redirect_analysis.fetch_error}</div>
                )}
              </div>
            </div>
          )}
        </GlassCard>

        <GlassCard className="p-5">
          <h2 className="font-editorial text-base font-semibold text-[#F1EDFF] mb-3 flex items-center gap-2">
            <Network className="w-4 h-4" /> IP Reputation & Hosting ASN Analyzer
          </h2>
          <form onSubmit={handleIPInspect} className="flex gap-2">
            <input
              type="text"
              value={ipInput}
              onChange={(e) => setIpInput(e.target.value)}
              placeholder="e.g., 1.1.1.1 or 8.8.8.8"
              className="glass-input flex-1 rounded-xl px-3.5 py-2.5 text-sm"
            />
            <SilverButton type="submit" disabled={loading}>
              <Search className="w-4 h-4" /> Lookup IP
            </SilverButton>
          </form>

          {ipData && (
            <div className="mt-4 space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-2">
                <div className="p-2.5 rounded-xl bg-white/[0.03] border border-[#8B5CF6]/20">
                  <div className="text-[#9F96B8]">IP Address</div>
                  <div className="text-[#F1EDFF] font-mono">{ipData.ip_address} (IPv{ipData.ip_version})</div>
                </div>
                <div className="p-2.5 rounded-xl bg-white/[0.03] border border-[#8B5CF6]/20">
                  <div className="text-[#9F96B8]">Private / Reserved</div>
                  <div className={ipData.is_private ? 'text-[#C75B65]' : 'text-[#91B9A0]'}>
                    {ipData.is_private ? 'Yes (SSRF Restricted)' : 'No (Public Routable)'}
                  </div>
                </div>
                <div className="p-2.5 rounded-xl bg-white/[0.03] border border-[#8B5CF6]/20">
                  <div className="text-[#9F96B8]">ASN / Organization</div>
                  <div className="text-[#F1EDFF]">{ipData.asn || 'N/A'} {ipData.as_org || ''}</div>
                </div>
                <div className="p-2.5 rounded-xl bg-white/[0.03] border border-[#8B5CF6]/20">
                  <div className="text-[#9F96B8]">Geolocation</div>
                  <div className="text-[#F1EDFF]">{ipData.city || 'N/A'}, {ipData.country_code || 'N/A'}</div>
                </div>
              </div>

              <div className="p-3 rounded-xl bg-white/[0.03] border border-[#8B5CF6]/20">
                <div className="text-[#9F96B8] uppercase mb-1">Observed URL Scans on this IP</div>
                {(ipData.related_scans || []).map((s: any) => (
                  <div key={s.id} className="flex justify-between py-1 border-b border-white/[0.05]">
                    <span className="truncate max-w-xs text-[#F1EDFF]">{s.normalized_url}</span>
                    <span className="text-[#C4B5FD]">{s.verdict_status} ({s.risk_score})</span>
                  </div>
                ))}
                {!ipData.related_scans?.length && <div className="text-[#9F96B8]">No prior scans mapped to this IP.</div>}
              </div>
            </div>
          )}
        </GlassCard>
      </div>
    </div>
  );
};
