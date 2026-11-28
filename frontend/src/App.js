import React, { useState, useMemo } from 'react';
import axios from 'axios';
import { Upload, FileText, Brain, CheckCircle, XCircle, TrendingUp, AlertCircle, Shield, ShieldAlert, ShieldCheck, Lock, Eye, Ban } from 'lucide-react';
import './App.css';

const API_BASE_URL = 'http://127.0.0.1:8000';

// Score Badge Component
const ScoreBadge = ({ score }) => {
  let bgColor = '#ef4444';
  if (score >= 7) bgColor = '#10b981';
  else if (score >= 5) bgColor = '#f59e0b';

  return (
    <div style={{
      backgroundColor: bgColor,
      color: 'white',
      padding: '0.5rem 1rem',
      borderRadius: '9999px',
      fontWeight: 'bold',
      fontSize: '1.5rem',
      display: 'inline-block'
    }}>
      {score}/10
    </div>
  );
};

// Risk Level Badge
const RiskBadge = ({ level }) => {
  const colors = {
    CRITICAL: { bg: '#dc2626', label: '🔴 CRITICAL' },
    HIGH:     { bg: '#ea580c', label: '🟠 HIGH' },
    MEDIUM:   { bg: '#d97706', label: '🟡 MEDIUM' },
    LOW:      { bg: '#65a30d', label: '🟢 LOW' },
    NONE:     { bg: '#16a34a', label: '✅ NONE DETECTED' },
  };
  const { bg, label } = colors[level] || colors['NONE'];
  return (
    <span style={{
      backgroundColor: bg,
      color: 'white',
      padding: '0.35rem 1rem',
      borderRadius: '9999px',
      fontWeight: '700',
      fontSize: '0.85rem',
      letterSpacing: '0.05em'
    }}>
      {label}
    </span>
  );
};

// Severity color helper
const severityColor = (severity) => {
  return {
    CRITICAL: '#dc2626',
    HIGH:     '#ea580c',
    MEDIUM:   '#d97706',
    LOW:      '#65a30d',
  }[severity] || '#6b7280';
};

// ==================== INJECTION BLOCK SCREEN ====================
const InjectionBlockScreen = ({ report, onReset }) => {
  const [showDetails, setShowDetails] = useState(false);

  return (
    <div style={{
      background: 'white', borderRadius: '20px',
      overflow: 'hidden', boxShadow: '0 10px 40px rgba(220,38,38,0.25)',
      border: '2px solid #dc2626', marginTop: '1rem'
    }}>
      {/* Red header bar */}
      <div style={{
        background: 'linear-gradient(135deg, #dc2626, #991b1b)',
        padding: '2rem', textAlign: 'center', color: 'white'
      }}>
        <Ban size={56} style={{ marginBottom: '1rem', opacity: 0.95 }} />
        <h2 style={{ fontSize: '1.8rem', fontWeight: '800', marginBottom: '0.5rem' }}>
          UPLOAD BLOCKED
        </h2>
        <p style={{ opacity: 0.9, fontSize: '1rem' }}>
          Adversarial content detected — request did not reach the AI
        </p>
      </div>

      <div style={{ padding: '2rem' }}>

        {/* Key stats */}
        <div style={{
          display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))',
          gap: '1rem', marginBottom: '2rem'
        }}>
          {[
            { label: 'Threat Level',    value: report.highest_threat_level, color: '#dc2626' },
            { label: 'Categories Hit',  value: report.total_categories_triggered, color: '#dc2626' },
            { label: 'AI Reached',      value: 'NO',   color: '#16a34a' },
            { label: 'Action Taken',    value: 'BLOCKED', color: '#dc2626' },
          ].map((s, i) => (
            <div key={i} style={{
              background: '#fef2f2', border: '1px solid #fecaca',
              borderRadius: '12px', padding: '1rem', textAlign: 'center'
            }}>
              <div style={{ fontSize: '1.4rem', fontWeight: '800', color: s.color }}>{s.value}</div>
              <div style={{ fontSize: '0.75rem', color: '#6b7280', marginTop: '0.2rem' }}>{s.label}</div>
            </div>
          ))}
        </div>

        {/* Findings */}
        <div style={{ marginBottom: '1.5rem' }}>
          <h3 style={{ color: '#dc2626', marginBottom: '1rem', fontSize: '1.1rem' }}>
            🚨 Injection Categories Detected
          </h3>
          {report.findings.map((finding, i) => (
            <div key={i} style={{
              background: '#fef2f2', border: '1px solid #fecaca',
              borderRadius: '12px', padding: '1.25rem', marginBottom: '0.75rem'
            }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: '0.5rem' }}>
                <div>
                  <span style={{ fontWeight: '700', color: '#991b1b', fontSize: '1rem' }}>
                    {finding.category}
                  </span>
                  <span style={{
                    marginLeft: '0.75rem', background: '#dc2626', color: 'white',
                    padding: '0.15rem 0.6rem', borderRadius: '9999px',
                    fontSize: '0.75rem', fontWeight: '700'
                  }}>
                    {finding.threat_level}
                  </span>
                </div>
                <span style={{ fontSize: '0.78rem', color: '#6b7280' }}>
                  {finding.triggers_found} pattern(s) matched
                </span>
              </div>
              <p style={{ color: '#6b7280', fontSize: '0.85rem', margin: '0.4rem 0 0.6rem' }}>
                {finding.description}
              </p>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.4rem' }}>
                <span style={{
                  background: '#fee2e2', color: '#991b1b',
                  padding: '0.2rem 0.6rem', borderRadius: '6px', fontSize: '0.75rem'
                }}>
                  {finding.owasp_reference}
                </span>
                <span style={{
                  background: '#fef3c7', color: '#92400e',
                  padding: '0.2rem 0.6rem', borderRadius: '6px', fontSize: '0.75rem'
                }}>
                  {finding.nist_control}
                </span>
              </div>
            </div>
          ))}
        </div>

        {/* Toggle: show matched snippets */}
        <button
          onClick={() => setShowDetails(!showDetails)}
          style={{
            background: 'none', border: '1px solid #dc2626', color: '#dc2626',
            borderRadius: '8px', padding: '0.4rem 1rem', cursor: 'pointer',
            fontSize: '0.85rem', fontWeight: '600', marginBottom: '1rem'
          }}
        >
          {showDetails ? '▲ Hide' : '▼ Show'} Matched Pattern Snippets
        </button>
        {showDetails && (
          <div style={{ marginBottom: '1.5rem' }}>
            {report.findings.flatMap(f => f.matches).map((m, i) => (
              <div key={i} style={{
                background: '#1e1e1e', borderRadius: '8px',
                padding: '0.75rem 1rem', marginBottom: '0.5rem'
              }}>
                <code style={{ color: '#f87171', fontSize: '0.85rem' }}>
                  "{m.snippet}"
                </code>
              </div>
            ))}
          </div>
        )}

        {/* CIA Impact */}
        <div style={{ marginBottom: '1.5rem' }}>
          <h4 style={{ color: '#991b1b', marginBottom: '0.75rem', fontSize: '0.95rem' }}>
            🔒 CIA Triad — Controls Enforced
          </h4>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '0.75rem' }}>
            {Object.entries(report.cia_impact).map(([key, val]) => (
              <div key={key} style={{
                background: '#f0fdf4', border: '1px solid #86efac',
                borderRadius: '10px', padding: '0.75rem'
              }}>
                <div style={{ fontSize: '0.7rem', fontWeight: '800', color: '#16a34a', textTransform: 'uppercase', letterSpacing: '0.08em', marginBottom: '0.3rem' }}>
                  {key}
                </div>
                <div style={{ fontSize: '0.8rem', color: '#374151' }}>{val}</div>
              </div>
            ))}
          </div>
        </div>

        {/* OWASP reference */}
        <div style={{
          background: '#fef3c7', borderRadius: '10px', padding: '0.75rem 1rem',
          marginBottom: '1.5rem', fontSize: '0.85rem', color: '#92400e'
        }}>
          📋 <strong>Framework Reference:</strong> {report.owasp_reference} ·{' '}
          {report.nist_controls.join(' · ')}
        </div>

        {/* Timestamp + action */}
        <div style={{
          background: '#f1f5f9', borderRadius: '8px', padding: '0.6rem 1rem',
          fontSize: '0.8rem', color: '#64748b', marginBottom: '1.5rem'
        }}>
          🕐 Scan: {new Date(report.scan_timestamp).toLocaleString()} · Action: {report.action_taken}
        </div>

        <button className="btn btn-primary" onClick={onReset} style={{ width: '100%', justifyContent: 'center' }}>
          ← Upload a Different Resume
        </button>
      </div>
    </div>
  );
};



// ==================== RISK DASHBOARD (Phase 3) ====================
const RiskDashboard = ({ dashboard }) => {
  const [showRegister, setShowRegister] = useState(true);
  if (!dashboard) return null;

  const score = dashboard.risk_score;
  const tier = dashboard.risk_tier;
  const tierColor = dashboard.risk_tier_color;

  // Score meter: arc from left to right
  const radius = 70;
  const circumference = Math.PI * radius; // half circle
  const progress = (score / 100) * circumference;

  const downloadCSV = () => {
    const headers = [
      'Threat ID','Threat','Category','Likelihood (1-5)','Impact (1-5)',
      'Inherent Risk Score','Residual Risk Score','Status','Instances',
      'Control Applied','NIST Control','ISO Control'
    ];
    const rows = dashboard.risk_register.map(r => [
      r.threat_id, r.threat, r.category, r.likelihood, r.impact,
      r.inherent_risk_score, r.residual_risk_score, r.status,
      r.instance_count, r.control_applied, r.nist_control, r.iso_control
    ]);
    const csv = [headers, ...rows].map(r => r.map(v => `"${String(v).replace(/"/g, "'")}"`).join(',')).join('');
    const blob = new Blob([csv], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `risk_register_${new Date().toISOString().slice(0,10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="analysis-card" style={{ border: `2px solid ${tierColor}`, marginBottom: '2rem', background: 'white' }}>

      {/* Header */}
      <div className="card-header" style={{ justifyContent: 'space-between', flexWrap: 'wrap', gap: '0.5rem', marginBottom: '1.5rem' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
          <Shield size={24} style={{ color: tierColor }} />
          <h3 style={{ color: '#333', margin: 0 }}>Risk Scoring Dashboard</h3>
          <span style={{ fontSize: '0.72rem', color: '#6b7280', fontStyle: 'italic' }}>NIST SP 800-30 Rev 1</span>
        </div>
        <button onClick={downloadCSV} style={{
          background: '#667eea', color: 'white', border: 'none',
          borderRadius: '8px', padding: '0.4rem 1rem', cursor: 'pointer',
          fontSize: '0.85rem', fontWeight: '600', display: 'flex', alignItems: 'center', gap: '0.4rem'
        }}>
          ⬇ Download Risk Register (CSV)
        </button>
      </div>

      {/* Score Meter + Stats row */}
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '2rem', alignItems: 'center', marginBottom: '2rem' }}>

        {/* SVG Arc Meter */}
        <div style={{ textAlign: 'center', minWidth: '180px' }}>
          <svg width="180" height="110" viewBox="0 0 180 110">
            {/* Background arc */}
            <path d="M 10 100 A 80 80 0 0 1 170 100" fill="none" stroke="#e5e7eb" strokeWidth="14" strokeLinecap="round" />
            {/* Score arc */}
            <path
              d="M 10 100 A 80 80 0 0 1 170 100"
              fill="none"
              stroke={tierColor}
              strokeWidth="14"
              strokeLinecap="round"
              strokeDasharray={circumference}
              strokeDashoffset={circumference - progress}
            />
            {/* Score text */}
            <text x="90" y="80" textAnchor="middle" fontSize="28" fontWeight="800" fill={tierColor}>{score}</text>
            <text x="90" y="97" textAnchor="middle" fontSize="10" fill="#6b7280">/100</text>
          </svg>
          <div style={{ marginTop: '-0.5rem' }}>
            <span style={{
              background: tierColor, color: 'white',
              padding: '0.3rem 1rem', borderRadius: '9999px',
              fontWeight: '800', fontSize: '0.9rem', letterSpacing: '0.05em'
            }}>{tier}</span>
            <p style={{ fontSize: '0.78rem', color: '#6b7280', marginTop: '0.5rem', maxWidth: '170px' }}>
              {dashboard.tier_description}
            </p>
          </div>
        </div>

        {/* Stats grid */}
        <div style={{ flex: 1, display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(130px, 1fr))', gap: '0.75rem' }}>
          {[
            { label: 'Threats Assessed', value: dashboard.total_threats_assessed, color: '#374151' },
            { label: 'Threats Detected', value: dashboard.threats_detected, color: tierColor },
            { label: 'All Mitigated', value: dashboard.threats_mitigated === dashboard.threats_detected ? 'YES' : 'PARTIAL', color: '#16a34a' },
            { label: 'Control Effectiveness', value: dashboard.control_effectiveness_pct + '%', color: '#667eea' },
            { label: 'Inherent Risk', value: dashboard.total_inherent_risk, color: '#ea580c' },
            { label: 'Residual Risk', value: dashboard.total_residual_risk, color: '#16a34a' },
          ].map((s, i) => (
            <div key={i} style={{
              background: '#f8f9ff', border: '1px solid #e5e7eb',
              borderRadius: '10px', padding: '0.75rem', textAlign: 'center'
            }}>
              <div style={{ fontSize: '1.3rem', fontWeight: '800', color: s.color }}>{s.value}</div>
              <div style={{ fontSize: '0.72rem', color: '#6b7280', marginTop: '0.2rem' }}>{s.label}</div>
            </div>
          ))}
        </div>
      </div>

      {/* Inherent vs Residual bar */}
      <div style={{ marginBottom: '1.5rem' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '0.4rem', fontSize: '0.82rem', color: '#6b7280' }}>
          <span>Inherent Risk (before controls)</span>
          <span>Residual Risk (after controls)</span>
        </div>
        <div style={{ background: '#e5e7eb', borderRadius: '9999px', height: '10px', position: 'relative', overflow: 'hidden' }}>
          <div style={{
            height: '100%', borderRadius: '9999px',
            background: `linear-gradient(90deg, ${tierColor} ${100 - dashboard.control_effectiveness_pct}%, #16a34a ${100 - dashboard.control_effectiveness_pct}%)`,
            width: '100%'
          }} />
        </div>
        <div style={{ fontSize: '0.78rem', color: '#16a34a', marginTop: '0.3rem', textAlign: 'right', fontWeight: '600' }}>
          Controls reduced risk by {dashboard.control_effectiveness_pct}%
        </div>
      </div>

      {/* Risk Register Table */}
      <div>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.75rem' }}>
          <h4 style={{ color: '#667eea', margin: 0, fontSize: '1rem' }}>
            📋 Formal Risk Register
          </h4>
          <button onClick={() => setShowRegister(!showRegister)} style={{
            background: 'none', border: '1px solid #667eea', color: '#667eea',
            borderRadius: '8px', padding: '0.25rem 0.75rem', cursor: 'pointer', fontSize: '0.82rem'
          }}>
            {showRegister ? 'Collapse ▲' : 'Expand ▼'}
          </button>
        </div>

        {showRegister && (
          <div style={{ overflowX: 'auto' }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.82rem' }}>
              <thead>
                <tr style={{ background: '#667eea', color: 'white' }}>
                  {['ID','Threat','L','I','Inherent','Residual','Status','Control Applied'].map((h, i) => (
                    <th key={i} style={{ padding: '0.5rem 0.75rem', textAlign: 'left', whiteSpace: 'nowrap' }}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {dashboard.risk_register.map((row, i) => {
                  const isDetected = row.detected;
                  const statusColor = row.status.includes('MITIGATED') ? '#16a34a'
                    : row.status === 'BLOCKED' ? '#dc2626'
                    : '#6b7280';
                  return (
                    <tr key={i} style={{ background: isDetected ? '#fefce8' : (i % 2 === 0 ? 'white' : '#f9fafb') }}>
                      <td style={{ padding: '0.5rem 0.75rem', color: '#6b7280', whiteSpace: 'nowrap' }}>{row.threat_id}</td>
                      <td style={{ padding: '0.5rem 0.75rem', fontWeight: isDetected ? '700' : '400', color: isDetected ? '#92400e' : '#374151' }}>
                        {row.threat}
                      </td>
                      <td style={{ padding: '0.5rem 0.75rem', textAlign: 'center', color: '#374151' }}>{row.likelihood}</td>
                      <td style={{ padding: '0.5rem 0.75rem', textAlign: 'center', color: '#374151' }}>{row.impact}</td>
                      <td style={{ padding: '0.5rem 0.75rem', textAlign: 'center', fontWeight: '600', color: '#ea580c' }}>{row.inherent_risk_score}</td>
                      <td style={{ padding: '0.5rem 0.75rem', textAlign: 'center', fontWeight: '600', color: '#16a34a' }}>{row.residual_risk_score}</td>
                      <td style={{ padding: '0.5rem 0.75rem', whiteSpace: 'nowrap' }}>
                        <span style={{ color: statusColor, fontWeight: '700', fontSize: '0.75rem' }}>{row.status}</span>
                      </td>
                      <td style={{ padding: '0.5rem 0.75rem', color: '#6b7280', fontSize: '0.78rem' }}>
                        {isDetected ? row.control_applied : 'N/A'}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Framework references */}
      <div style={{ marginTop: '1.25rem', display: 'flex', flexWrap: 'wrap', gap: '0.4rem' }}>
        {dashboard.framework_references.map((f, i) => (
          <span key={i} style={{
            background: '#fef3c7', color: '#92400e',
            padding: '0.25rem 0.65rem', borderRadius: '9999px', fontSize: '0.75rem', fontWeight: '600'
          }}>📋 {f}</span>
        ))}
      </div>
      <div style={{ marginTop: '0.75rem', fontSize: '0.78rem', color: '#9ca3af' }}>
        Generated: {new Date(dashboard.generated_at).toLocaleString()} · {dashboard.methodology}
      </div>
    </div>
  );
};

// ==================== SECURITY PANEL (PII) ====================
const SecurityPanel = ({ report }) => {
  const [expanded, setExpanded] = useState(true);
  const [showFramework, setShowFramework] = useState(false);

  if (!report) return null;

  return (
    <div className="analysis-card" style={{
      border: '2px solid #667eea',
      background: 'linear-gradient(135deg, #f8f9ff 0%, #f0f4ff 100%)',
      marginBottom: '2rem'
    }}>
      {/* Header */}
      <div className="card-header" style={{ marginBottom: '0', justifyContent: 'space-between', flexWrap: 'wrap', gap: '0.5rem' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
          <Shield size={24} style={{ color: '#667eea' }} />
          <h3 style={{ color: '#333', margin: 0 }}>Security Report — PII Detection & Masking</h3>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
          <RiskBadge level={report.risk_level} />
          <button
            onClick={() => setExpanded(!expanded)}
            style={{
              background: 'none', border: '1px solid #667eea', color: '#667eea',
              borderRadius: '8px', padding: '0.3rem 0.75rem', cursor: 'pointer', fontSize: '0.85rem'
            }}
          >
            {expanded ? 'Collapse ▲' : 'Expand ▼'}
          </button>
        </div>
      </div>

      {expanded && (
        <div style={{ marginTop: '1.5rem' }}>

          {/* Summary Stats Row */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(140px, 1fr))', gap: '1rem', marginBottom: '1.5rem' }}>
            {[
              { label: 'PII Types Found', value: report.total_pii_types, icon: <Eye size={18} /> },
              { label: 'Total Instances', value: report.total_pii_instances, icon: <ShieldAlert size={18} /> },
              { label: 'Masked Before AI', value: report.ai_received_masked_data ? 'YES' : 'NO', icon: <Lock size={18} />, highlight: true },
              { label: 'Risk Level', value: report.risk_level, icon: <Shield size={18} /> },
            ].map((stat, i) => (
              <div key={i} style={{
                background: stat.highlight ? '#667eea' : 'white',
                color: stat.highlight ? 'white' : '#333',
                padding: '1rem',
                borderRadius: '12px',
                textAlign: 'center',
                boxShadow: '0 2px 8px rgba(0,0,0,0.08)',
                border: stat.highlight ? 'none' : '1px solid #e5e7eb'
              }}>
                <div style={{ display: 'flex', justifyContent: 'center', marginBottom: '0.4rem', opacity: 0.8 }}>{stat.icon}</div>
                <div style={{ fontSize: '1.4rem', fontWeight: '800', marginBottom: '0.2rem' }}>{stat.value}</div>
                <div style={{ fontSize: '0.75rem', opacity: 0.85 }}>{stat.label}</div>
              </div>
            ))}
          </div>

          {/* Scan Timestamp */}
          <div style={{
            background: '#f1f5f9', borderRadius: '8px', padding: '0.6rem 1rem',
            fontSize: '0.8rem', color: '#64748b', marginBottom: '1.5rem',
            display: 'flex', alignItems: 'center', gap: '0.5rem'
          }}>
            <ShieldCheck size={14} />
            <span>Scan completed: {new Date(report.scan_timestamp).toLocaleString()} UTC · AI only received masked data</span>
          </div>

          {/* PII Findings Table */}
          {report.findings.length > 0 ? (
            <div style={{ marginBottom: '1.5rem' }}>
              <h4 style={{ color: '#667eea', marginBottom: '0.75rem', fontSize: '1rem' }}>
                🔍 PII Findings (Masked Before AI Processing)
              </h4>
              <div style={{ overflowX: 'auto' }}>
                <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.9rem' }}>
                  <thead>
                    <tr style={{ background: '#667eea', color: 'white' }}>
                      <th style={{ padding: '0.6rem 1rem', textAlign: 'left', borderRadius: '8px 0 0 0' }}>PII Type</th>
                      <th style={{ padding: '0.6rem 1rem', textAlign: 'center' }}>Count</th>
                      <th style={{ padding: '0.6rem 1rem', textAlign: 'center' }}>Severity</th>
                      <th style={{ padding: '0.6rem 1rem', textAlign: 'left' }}>Mask Applied</th>
                      <th style={{ padding: '0.6rem 1rem', textAlign: 'left', borderRadius: '0 8px 0 0' }}>NIST Control</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.findings.map((finding, i) => (
                      <tr key={i} style={{ background: i % 2 === 0 ? 'white' : '#f8f9ff' }}>
                        <td style={{ padding: '0.6rem 1rem', fontWeight: '600', color: '#333' }}>{finding.type}</td>
                        <td style={{ padding: '0.6rem 1rem', textAlign: 'center' }}>
                          <span style={{
                            background: severityColor(finding.severity),
                            color: 'white', padding: '0.15rem 0.6rem',
                            borderRadius: '9999px', fontSize: '0.8rem', fontWeight: '700'
                          }}>{finding.count}</span>
                        </td>
                        <td style={{ padding: '0.6rem 1rem', textAlign: 'center' }}>
                          <span style={{ color: severityColor(finding.severity), fontWeight: '700', fontSize: '0.82rem' }}>
                            {finding.severity}
                          </span>
                        </td>
                        <td style={{ padding: '0.6rem 1rem' }}>
                          <code style={{
                            background: '#fee2e2', color: '#dc2626',
                            padding: '0.1rem 0.5rem', borderRadius: '4px', fontSize: '0.8rem'
                          }}>{finding.mask_applied}</code>
                        </td>
                        <td style={{ padding: '0.6rem 1rem', color: '#64748b', fontSize: '0.8rem' }}>{finding.nist_control}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ) : (
            <div style={{
              background: '#f0fdf4', border: '1px solid #86efac', borderRadius: '10px',
              padding: '1rem 1.25rem', marginBottom: '1.5rem', display: 'flex',
              alignItems: 'center', gap: '0.75rem', color: '#16a34a'
            }}>
              <ShieldCheck size={20} />
              <span style={{ fontWeight: '600' }}>No PII detected in this document. Resume is clean for AI processing.</span>
            </div>
          )}

          {/* Controls Applied */}
          <div style={{ marginBottom: '1.25rem' }}>
            <h4 style={{ color: '#667eea', marginBottom: '0.6rem', fontSize: '1rem' }}>🛡️ Security Controls Applied</h4>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem' }}>
              {report.controls_applied.map((control, i) => (
                <span key={i} style={{
                  background: '#ede9fe', color: '#6d28d9',
                  padding: '0.3rem 0.75rem', borderRadius: '9999px', fontSize: '0.8rem', fontWeight: '600'
                }}>✓ {control}</span>
              ))}
            </div>
          </div>

          {/* CIA Triad */}
          <div style={{ marginBottom: '1.25rem' }}>
            <h4 style={{ color: '#667eea', marginBottom: '0.75rem', fontSize: '1rem' }}>🔒 CIA Triad Impact Assessment</h4>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '0.75rem' }}>
              {Object.entries(report.cia_impact).map(([key, value]) => (
                <div key={key} style={{
                  background: 'white', border: '1px solid #e5e7eb',
                  borderRadius: '10px', padding: '0.75rem 1rem'
                }}>
                  <div style={{ fontSize: '0.7rem', fontWeight: '800', color: '#667eea', textTransform: 'uppercase', letterSpacing: '0.08em', marginBottom: '0.3rem' }}>
                    {key}
                  </div>
                  <div style={{ fontSize: '0.82rem', color: '#374151', lineHeight: '1.4' }}>{value}</div>
                </div>
              ))}
            </div>
          </div>

          {/* Framework Alignment Toggle */}
          <div>
            <button
              onClick={() => setShowFramework(!showFramework)}
              style={{
                background: 'none', border: '1px solid #667eea', color: '#667eea',
                borderRadius: '8px', padding: '0.4rem 1rem', cursor: 'pointer',
                fontSize: '0.85rem', fontWeight: '600', marginBottom: '0.75rem'
              }}
            >
              {showFramework ? '▲ Hide' : '▼ Show'} Framework Alignment (NIST / ISO 27001)
            </button>
            {showFramework && (
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem' }}>
                {report.framework_alignment.map((f, i) => (
                  <span key={i} style={{
                    background: '#fef3c7', color: '#92400e',
                    padding: '0.3rem 0.75rem', borderRadius: '9999px', fontSize: '0.8rem', fontWeight: '600'
                  }}>📋 {f}</span>
                ))}
              </div>
            )}
          </div>

        </div>
      )}
    </div>
  );
};


// ==================== MAIN APP ====================
function App() {
  const [currentView, setCurrentView] = useState('home');
  const [selectedFile, setSelectedFile] = useState(null);
  const [loading, setLoading] = useState(false);
  const [analysisResult, setAnalysisResult] = useState(null);
  const [riskDashboard, setRiskDashboard] = useState(null);
  const [injectionReport, setInjectionReport] = useState(null);  // Phase 2
  const [interviewQuestions, setInterviewQuestions] = useState(null);
  const [currentQuestionIndex, setCurrentQuestionIndex] = useState(0);
  const [userAnswer, setUserAnswer] = useState('');
  const [answerEvaluation, setAnswerEvaluation] = useState(null);
  const [error, setError] = useState(null);

  const handleFileSelect = (event) => {
    const file = event.target.files[0];
    if (file) {
      const validTypes = ['.pdf', '.docx', '.txt'];
      const fileExt = file.name.substring(file.name.lastIndexOf('.')).toLowerCase();
      if (validTypes.includes(fileExt)) {
        setSelectedFile(file);
        setError(null);
        setInjectionReport(null);  // clear any previous block
      } else {
        setError('Please upload a PDF, DOCX, or TXT file');
        setSelectedFile(null);
      }
    }
  };

  const analyzeResume = async () => {
    if (!selectedFile) { setError('Please select a file first'); return; }
    setLoading(true);
    setError(null);
    setInjectionReport(null);
    const formData = new FormData();
    formData.append('file', selectedFile);
    try {
      const response = await axios.post(`${API_BASE_URL}/api/upload-resume`, formData, {
        headers: { 'Content-Type': 'multipart/form-data' },
      });
      setAnalysisResult(response.data);
      setRiskDashboard(response.data.risk_dashboard || null);
      setCurrentView('analysis');
    } catch (err) {
      // Check if this is a prompt injection block (structured 400 detail)
      const detail = err.response?.data?.detail;
      if (detail?.error_type === 'PROMPT_INJECTION_DETECTED') {
        setInjectionReport(detail.injection_report);
        setCurrentView('injection_blocked');
      } else {
        setError(typeof detail === 'string' ? detail : 'Error analyzing resume. Please try again.');
      }
    } finally {
      setLoading(false);
    }
  };

  const generateQuestions = async () => {
    if (!selectedFile) { setError('Please select a file first'); return; }
    setLoading(true);
    setError(null);
    setInjectionReport(null);
    const formData = new FormData();
    formData.append('file', selectedFile);
    try {
      const response = await axios.post(`${API_BASE_URL}/api/generate-questions`, formData, {
        headers: { 'Content-Type': 'multipart/form-data' },
      });
      setInterviewQuestions(response.data.questions);
      setCurrentView('interview');
      setCurrentQuestionIndex(0);
      setUserAnswer('');
      setAnswerEvaluation(null);
    } catch (err) {
      const detail = err.response?.data?.detail;
      if (detail?.error_type === 'PROMPT_INJECTION_DETECTED') {
        setInjectionReport(detail.injection_report);
        setCurrentView('injection_blocked');
      } else {
        setError(typeof detail === 'string' ? detail : 'Error generating questions. Please try again.');
      }
    } finally {
      setLoading(false);
    }
  };

  const evaluateAnswer = async () => {
    if (!userAnswer.trim()) { setError('Please provide an answer first'); return; }
    setLoading(true);
    setError(null);
    const allQuestions = [
      ...interviewQuestions.technical_questions,
      ...interviewQuestions.behavioral_questions,
      ...interviewQuestions.situational_questions,
    ];
    const question = allQuestions[currentQuestionIndex];
    try {
      const response = await axios.post(`${API_BASE_URL}/api/evaluate-answer`, {
        question, answer: userAnswer,
      });
      setAnswerEvaluation(response.data.evaluation);
    } catch (err) {
      setError(err.response?.data?.detail || 'Error evaluating answer. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  const nextQuestion = () => {
    const totalQuestions = Object.values(interviewQuestions).flat().length;
    if (currentQuestionIndex < totalQuestions - 1) {
      setCurrentQuestionIndex(currentQuestionIndex + 1);
      setUserAnswer('');
      setAnswerEvaluation(null);
    }
  };

  const currentQuestion = useMemo(() => {
    if (!interviewQuestions) return null;
    const allQuestions = [
      ...interviewQuestions.technical_questions,
      ...interviewQuestions.behavioral_questions,
      ...interviewQuestions.situational_questions,
    ];
    return allQuestions[currentQuestionIndex];
  }, [interviewQuestions, currentQuestionIndex]);

  const totalQuestions = useMemo(() => {
    if (!interviewQuestions) return 0;
    return Object.values(interviewQuestions).flat().length;
  }, [interviewQuestions]);

  return (
    <div className="App">
      <nav className="navbar">
        <div className="nav-brand">
          <Brain size={32} />
          <span>Resume Analyzer AI</span>
        </div>
        {/* Security badge in navbar */}
        <div style={{
          display: 'flex', alignItems: 'center', gap: '0.4rem',
          background: '#f0fdf4', border: '1px solid #86efac',
          borderRadius: '9999px', padding: '0.3rem 0.85rem', fontSize: '0.8rem',
          color: '#16a34a', fontWeight: '600'
        }}>
          <ShieldCheck size={14} />
          PII Protection Active
        </div>
      </nav>

      <main className="main-content">

        {/* HOME VIEW */}
        {currentView === 'home' && (
          <div className="home-view">
            <div className="hero-section">
              <Brain className="hero-icon" size={80} />
              <h1 className="hero-title">AI Resume Analyzer & Interview Prep</h1>
              <p className="hero-subtitle">
                Get instant AI-powered feedback on your resume. Your personal data is automatically detected and masked before any AI processing.
              </p>
            </div>

            <div className="upload-section">
              <div className="upload-box">
                <input
                  type="file"
                  id="fileInput"
                  accept=".pdf,.docx,.txt"
                  onChange={handleFileSelect}
                  style={{ display: 'none' }}
                />
                <label htmlFor="fileInput" className="upload-label">
                  <Upload size={48} />
                  <p className="upload-text">
                    {selectedFile ? selectedFile.name : 'Click to upload your resume'}
                  </p>
                  <p className="upload-hint">PDF, DOCX, or TXT · PII auto-masked before AI</p>
                </label>
              </div>

              {selectedFile && (
                <div className="action-buttons">
                  <button className="btn btn-primary" onClick={analyzeResume} disabled={loading}>
                    {loading ? <><div className="spinner"></div>Analyzing...</> : <><FileText size={20} />Analyze Resume</>}
                  </button>
                  <button className="btn btn-secondary" onClick={generateQuestions} disabled={loading}>
                    {loading ? <><div className="spinner"></div>Generating...</> : <><Brain size={20} />Interview Questions</>}
                  </button>
                </div>
              )}

              {error && (
                <div className="error-message">
                  <AlertCircle size={20} />
                  {error}
                </div>
              )}
            </div>

            <div className="features-section">
              <div className="feature-card">
                <FileText size={40} />
                <h3>Smart Analysis</h3>
                <p>AI analyzes your resume and provides actionable feedback to improve it</p>
              </div>
              <div className="feature-card">
                <Shield size={40} />
                <h3>PII Protection</h3>
                <p>Emails, phone numbers, SSNs and addresses are auto-masked before reaching the AI</p>
              </div>
              <div className="feature-card">
                <TrendingUp size={40} />
                <h3>Instant Feedback</h3>
                <p>Practice answers and receive AI-powered evaluation in real-time</p>
              </div>
            </div>
          </div>
        )}

        {/* INJECTION BLOCKED VIEW */}
        {currentView === 'injection_blocked' && injectionReport && (
          <div className="analysis-view">
            <InjectionBlockScreen
              report={injectionReport}
              onReset={() => {
                setCurrentView('home');
                setSelectedFile(null);
                setInjectionReport(null);
              }}
            />
          </div>
        )}

        {/* ANALYSIS VIEW */}
        {currentView === 'analysis' && analysisResult && (
          <div className="analysis-view">
            <button className="btn btn-back" onClick={() => setCurrentView('home')}>← Back to Home</button>

            <div className="analysis-header">
              <h1>Resume Analysis Results</h1>
              <ScoreBadge score={analysisResult.analysis.overall_score} />
            </div>

            {/* RISK DASHBOARD — appears first as the headline number */}
            <RiskDashboard dashboard={riskDashboard} />

            {/* SECURITY PANEL — PII details below */}
            <SecurityPanel report={analysisResult.security_report} />

            <div className="analysis-summary">
              <h2>Summary</h2>
              <p>{analysisResult.analysis.summary}</p>
            </div>

            <div className="analysis-grid">
              <div className="analysis-card strengths">
                <div className="card-header">
                  <CheckCircle size={24} />
                  <h3>Strengths</h3>
                </div>
                <ul>
                  {analysisResult.analysis.strengths.map((s, i) => <li key={i}>{s}</li>)}
                </ul>
              </div>

              <div className="analysis-card weaknesses">
                <div className="card-header">
                  <XCircle size={24} />
                  <h3>Areas for Improvement</h3>
                </div>
                <ul>
                  {analysisResult.analysis.weaknesses.map((w, i) => <li key={i}>{w}</li>)}
                </ul>
              </div>
            </div>

            <div className="analysis-card suggestions">
              <div className="card-header">
                <TrendingUp size={24} />
                <h3>Actionable Suggestions</h3>
              </div>
              <ol>
                {analysisResult.analysis.suggestions.map((s, i) => <li key={i}>{s}</li>)}
              </ol>
            </div>

            {analysisResult.analysis.keywords_missing.length > 0 && (
              <div className="analysis-card keywords">
                <div className="card-header">
                  <AlertCircle size={24} />
                  <h3>Missing Keywords</h3>
                </div>
                <div className="keywords-list">
                  {analysisResult.analysis.keywords_missing.map((k, i) => (
                    <span key={i} className="keyword-badge">{k}</span>
                  ))}
                </div>
              </div>
            )}

            <div className="analysis-card formatting">
              <div className="card-header">
                <FileText size={24} />
                <h3>Formatting Feedback</h3>
              </div>
              <p>{analysisResult.analysis.formatting_feedback}</p>
            </div>

            <div style={{ textAlign: 'center', marginTop: '1rem', marginBottom: '2rem' }}>
              <button className="btn btn-secondary" onClick={generateQuestions} disabled={loading}>
                {loading ? <><div className="spinner"></div>Generating...</> : <><Brain size={20} />Generate Interview Questions</>}
              </button>
            </div>
          </div>
        )}

        {/* INTERVIEW VIEW */}
        {currentView === 'interview' && interviewQuestions && (
          <div className="interview-view">
            <button className="btn btn-back" onClick={() => setCurrentView('home')}>← Back to Home</button>

            <div className="interview-header">
              <h1>Interview Practice</h1>
              <div className="question-counter">Question {currentQuestionIndex + 1} of {totalQuestions}</div>
            </div>

            <div className="question-card">
              <h3>Question:</h3>
              <p className="question-text">{currentQuestion}</p>
            </div>

            <div className="answer-section">
              <h3>Your Answer:</h3>
              <textarea
                className="answer-input"
                value={userAnswer}
                onChange={(e) => setUserAnswer(e.target.value)}
                placeholder="Type your answer here..."
                rows={8}
                disabled={answerEvaluation !== null}
              />

              {!answerEvaluation ? (
                <button className="btn btn-primary" onClick={evaluateAnswer} disabled={loading || !userAnswer.trim()}>
                  {loading ? <><div className="spinner"></div>Evaluating...</> : 'Submit Answer'}
                </button>
              ) : (
                <div className="evaluation-card">
                  <div className="evaluation-header">
                    <h3>AI Evaluation</h3>
                    <ScoreBadge score={answerEvaluation.score} />
                  </div>

                  <div className="evaluation-section">
                    <h4>Feedback:</h4>
                    <p>{answerEvaluation.feedback}</p>
                  </div>

                  <div className="evaluation-section">
                    <h4>✅ What You Did Well:</h4>
                    <ul>
                      {answerEvaluation.strong_points.map((p, i) => <li key={i}>{p}</li>)}
                    </ul>
                  </div>

                  <div className="evaluation-section">
                    <h4>💡 Suggestions for Improvement:</h4>
                    <ul>
                      {answerEvaluation.suggestions.map((s, i) => <li key={i}>{s}</li>)}
                    </ul>
                  </div>

                  {currentQuestionIndex < totalQuestions - 1 && (
                    <button className="btn btn-primary" onClick={nextQuestion}>Next Question →</button>
                  )}

                  {currentQuestionIndex === totalQuestions - 1 && (
                    <div className="completion-message">
                      <CheckCircle size={48} />
                      <h3>Great Job! You've completed all questions.</h3>
                      <button className="btn btn-primary" onClick={() => setCurrentView('home')}>
                        Start New Session
                      </button>
                    </div>
                  )}
                </div>
              )}
            </div>

            {error && (
              <div className="error-message">
                <AlertCircle size={20} />
                {error}
              </div>
            )}
          </div>
        )}
      </main>

      <footer className="footer">
        <p>Built with React, FastAPI & Groq AI | 🔒 PII Protection · 🛡️ Prompt Injection Detection | NIST SP 800-53 · OWASP LLM01 · ISO 27001</p>
      </footer>
    </div>
  );
}

export default App;