import { Info, Mail, ShieldCheck } from 'lucide-react';
import type { EmailDnsAudit, Port25Status } from '@quantafeed/core/browser';
import { DiffBlock } from './DiffBlock';
import { VerdictBadge } from './VerdictBadge';

interface EmailDnsTabProps {
  emailDns?: EmailDnsAudit;
  streaming?: boolean;
}

const PORT25_LABELS: Record<Port25Status, { label: string; detail: string }> = {
  open: {
    label: 'PORT 25 REACHABLE',
    detail: 'Direct SMTP STARTTLS handshake completed over TCP/25.',
  },
  egress_blocked: {
    label: 'PORT 25 EGRESS BLOCKED',
    detail:
      'Outbound TCP/25 is blocked by this hosting network — MX STARTTLS was not falsely failed. Run `npx quantafeed-pqc-scan domain <domain>` from an unrestricted network for direct port-25 STARTTLS verification.',
  },
  timeout: {
    label: 'PORT 25 TIMEOUT',
    detail: 'SMTP connection on port 25 timed out; verify firewall/egress policy.',
  },
  skipped: {
    label: 'PORT 25 SKIPPED',
    detail: 'Direct SMTP port-25 probing was skipped in this run mode.',
  },
};

export function EmailDnsTab({ emailDns, streaming }: EmailDnsTabProps) {
  if (!emailDns) {
    return (
      <div className="panel">
        <div className="empty-state">
          {streaming
            ? 'Inspecting DNSSEC AD/DNSKEY, MTA-STS, DANE/TLSA, DKIM selectors, and MX STARTTLS…'
            : 'No Email & DNSSEC audit data available.'}
        </div>
      </div>
    );
  }

  const port25Info = PORT25_LABELS[emailDns.port25Status] ?? PORT25_LABELS.skipped;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      {/* Honest Port-25 Egress Transparency Bar */}
      <div className="port25-notice">
        <Info size={15} strokeWidth={1.7} style={{ flexShrink: 0, marginTop: 2 }} />
        <div>
          <span className="meta-pill" style={{ marginRight: 8 }}>
            {port25Info.label}
          </span>
          <span>{port25Info.detail}</span>
        </div>
      </div>

      {/* 2x2 Architectural Grid */}
      <div className="email-grid">
        {/* 1. DNSSEC */}
        <section className="panel">
          <div className="panel-header">
            <div className="panel-title">
              <ShieldCheck size={14} strokeWidth={1.6} />
              <span>DNSSEC &amp; DNSKEY Algorithms</span>
            </div>
            <VerdictBadge verdict={emailDns.dnssec.verdict} />
          </div>
          <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div className="kv-list">
              <div className="kv-key">Status</div>
              <div className="kv-val mono">
                {emailDns.dnssec.enabled ? 'SIGNED' : 'UNSIGNED'} · AD Flag:{' '}
                {emailDns.dnssec.authenticatedData ? 'TRUE' : 'FALSE'}
              </div>
              <div className="kv-key">Summary</div>
              <div className="kv-val">{emailDns.dnssec.summary}</div>
            </div>

            {emailDns.dnssec.algorithms.length > 0 ? (
              <div className="table-scroll">
                <table className="metro-table">
                  <thead>
                    <tr>
                      <th>Alg ID</th>
                      <th>Algorithm</th>
                      <th>Verdict</th>
                    </tr>
                  </thead>
                  <tbody>
                    {emailDns.dnssec.algorithms.map((alg, i) => (
                      <tr key={`${alg.id}-${i}`}>
                        <td className="mono">{alg.id}</td>
                        <td>
                          <div className="mono" style={{ fontSize: 12 }}>{alg.name}</div>
                          <div style={{ fontSize: 11.5, color: 'var(--ink-muted)' }}>{alg.note}</div>
                        </td>
                        <td>
                          <VerdictBadge verdict={alg.verdict} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div style={{ fontSize: 12.5, color: 'var(--ink-muted)' }}>
                No DNSKEY records returned for this zone.
              </div>
            )}
          </div>
        </section>

        {/* 2. MTA-STS & DANE/TLSA */}
        <section className="panel">
          <div className="panel-header">
            <div className="panel-title">
              <Mail size={14} strokeWidth={1.6} />
              <span>MTA-STS &amp; DANE / TLSA</span>
            </div>
            <VerdictBadge verdict={emailDns.mtaSts.verdict} />
          </div>
          <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div>
              <div className="wire-box-title">
                <span>MTA-STS Policy</span>
                <span className="mono">
                  {emailDns.mtaSts.hasRecord
                    ? (emailDns.mtaSts.mode ?? 'record present').toUpperCase()
                    : 'MISSING'}
                </span>
              </div>
              <p style={{ fontSize: 12.5, color: 'var(--ink-secondary)', marginBottom: 6 }}>
                {emailDns.mtaSts.summary}
              </p>
              {emailDns.mtaSts.maxAge !== undefined && (
                <div className="mono" style={{ fontSize: 11.5, color: 'var(--ink-muted)' }}>
                  max_age: {emailDns.mtaSts.maxAge}s
                  {emailDns.mtaSts.mxPatterns && emailDns.mtaSts.mxPatterns.length > 0
                    ? ` · mx: ${emailDns.mtaSts.mxPatterns.join(', ')}`
                    : ''}
                </div>
              )}
            </div>

            <div style={{ borderTop: '1px solid var(--border-hairline)', paddingTop: 12 }}>
              <div className="wire-box-title">
                <span>DANE / TLSA Records</span>
                <VerdictBadge verdict={emailDns.dane.verdict} />
              </div>
              <p style={{ fontSize: 12.5, color: 'var(--ink-secondary)' }}>
                {emailDns.dane.summary}
              </p>
              {emailDns.dane.records.length > 0 && (
                <div style={{ marginTop: 8, display: 'flex', flexDirection: 'column', gap: 4 }}>
                  {emailDns.dane.records.map((r, i) => (
                    <div key={i} className="mono" style={{ fontSize: 11.5, color: 'var(--ink-primary)' }}>
                      {r.mxHost} → {r.usage} {r.selector} {r.matchingType}
                    </div>
                  ))}
                </div>
              )}
            </div>

            {(emailDns.spfRecord || emailDns.dmarcRecord) && (
              <div style={{ borderTop: '1px solid var(--border-hairline)', paddingTop: 12 }}>
                <div className="wire-box-title">
                  <span>SPF &amp; DMARC Signals</span>
                </div>
                {emailDns.spfRecord && (
                  <div className="mono" style={{ fontSize: 11.5, color: 'var(--ink-secondary)', wordBreak: 'break-all', marginBottom: 4 }}>
                    SPF: {emailDns.spfRecord}
                  </div>
                )}
                {emailDns.dmarcRecord && (
                  <div className="mono" style={{ fontSize: 11.5, color: 'var(--ink-secondary)', wordBreak: 'break-all' }}>
                    DMARC: {emailDns.dmarcRecord}
                  </div>
                )}
              </div>
            )}
          </div>
        </section>

        {/* 3. DKIM Selectors */}
        <section className="panel">
          <div className="panel-header">
            <div className="panel-title">
              <span>DKIM Signing Keys</span>
              <span className="meta-pill">{emailDns.dkim.length} selectors</span>
            </div>
          </div>
          {emailDns.dkim.length > 0 ? (
            <div className="table-scroll">
              <table className="metro-table">
                <thead>
                  <tr>
                    <th>Selector</th>
                    <th>Key Algorithm</th>
                    <th>Verdict</th>
                  </tr>
                </thead>
                <tbody>
                  {emailDns.dkim.map((dk) => (
                    <tr key={dk.recordName}>
                      <td>
                        <div className="mono" style={{ fontWeight: 500 }}>{dk.selector}</div>
                        <div className="mono" style={{ fontSize: 11, color: 'var(--ink-muted)' }}>
                          {dk.recordName}
                        </div>
                      </td>
                      <td>
                        <div className="mono" style={{ fontSize: 12 }}>
                          {dk.keyType}
                          {dk.keyBits ? ` ${dk.keyBits}-bit` : ''}
                        </div>
                        <div style={{ fontSize: 11.5, color: 'var(--ink-muted)' }}>{dk.note}</div>
                      </td>
                      <td>
                        <VerdictBadge verdict={dk.verdict} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="empty-state">
              No common DKIM selector records discovered via passive DNS lookup.
            </div>
          )}
        </section>

        {/* 4. MX STARTTLS Hosts */}
        <section className="panel">
          <div className="panel-header">
            <div className="panel-title">
              <span>MX Mail Exchangers &amp; STARTTLS</span>
              <span className="meta-pill">{emailDns.mxHosts.length} hosts</span>
            </div>
          </div>
          {emailDns.mxHosts.length > 0 ? (
            <div className="table-scroll">
              <table className="metro-table">
                <thead>
                  <tr>
                    <th>Pri</th>
                    <th>MX Exchange</th>
                    <th>Port 25 / Group</th>
                    <th>Verdict</th>
                  </tr>
                </thead>
                <tbody>
                  {emailDns.mxHosts.map((mx) => (
                    <tr key={`${mx.priority}-${mx.exchange}`}>
                      <td className="mono" style={{ color: 'var(--ink-muted)' }}>
                        {mx.priority}
                      </td>
                      <td>
                        <div className="mono" style={{ fontWeight: 500 }}>{mx.exchange}</div>
                        {mx.provider && (
                          <div style={{ fontSize: 11.5, color: 'var(--ink-muted)' }}>
                            {mx.provider}
                          </div>
                        )}
                      </td>
                      <td>
                        {mx.tlsResult?.wire?.negotiatedGroup ? (
                          <span className="mono" style={{ fontSize: 12 }}>
                            {mx.tlsResult.wire.negotiatedGroup.hex}{' '}
                            {mx.tlsResult.wire.negotiatedGroup.name}
                          </span>
                        ) : (
                          <span className="meta-pill">{mx.port25Status.toUpperCase()}</span>
                        )}
                        <div style={{ fontSize: 11.5, color: 'var(--ink-muted)', marginTop: 2 }}>
                          {mx.summary}
                        </div>
                      </td>
                      <td>
                        <VerdictBadge verdict={mx.verdict} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="empty-state">No MX records found for this domain.</div>
          )}
        </section>
      </div>

      {emailDns.remediations.length > 0 && (
        <div className="remediation-list">
          {emailDns.remediations.map((rem) => (
            <DiffBlock key={rem.id} item={rem} />
          ))}
        </div>
      )}
    </div>
  );
}
