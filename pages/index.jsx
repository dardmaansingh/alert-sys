import React, { useState, useEffect } from 'react';
import Head from 'next/head';

export default function Dashboard() {
  const [activeTab, setActiveTab] = useState('alerts');
  const [statusData, setStatusData] = useState(null);
  const [logs, setLogs] = useState([]);
  const [summaries, setSummaries] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(false);
  const [actionMessage, setActionMessage] = useState('');
  const [selectedActivity, setSelectedActivity] = useState('ACT-01');
  const [logSearch, setLogSearch] = useState('');
  const [autoRefresh, setAutoRefresh] = useState(true);

  // Fetch all state from API
  const refreshData = async () => {
    try {
      const [resStatus, resAlerts, resSummaries, resLogs] = await Promise.all([
        fetch('/api/status').then(r => r.json()),
        fetch('/api/e4/alerts').then(r => r.json()),
        fetch('/api/e4/summaries').then(r => r.json()),
        fetch(`/api/e4/logs?search=${encodeURIComponent(logSearch)}&limit=50`).then(r => r.json())
      ]);

      if (resStatus.success) setStatusData(resStatus);
      if (resAlerts.success) setAlerts(resAlerts.alerts);
      if (resSummaries.success) setSummaries(resSummaries.summaries);
      if (resLogs.success) setLogs(resLogs.logs);
    } catch (err) {
      console.error('Failed to refresh data:', err);
    }
  };

  useEffect(() => {
    refreshData();
    let interval = null;
    if (autoRefresh) {
      interval = setInterval(refreshData, 2500);
    }
    return () => {
      if (interval) clearInterval(interval);
    };
  }, [autoRefresh, logSearch]);

  // Trigger Simulation
  const runSimulation = async (type, activityId = null) => {
    setLoading(true);
    setActionMessage(`Running simulation: ${type}...`);
    try {
      const res = await fetch('/api/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ type, activityId })
      });
      const data = await res.json();
      if (data.success) {
        setActionMessage(`✓ ${data.result.description}`);
        await refreshData();
      } else {
        setActionMessage(`✗ Error: ${data.error}`);
      }
    } catch (err) {
      setActionMessage(`✗ Simulation failed: ${err.message}`);
    } finally {
      setLoading(false);
    }
  };

  // Flush E2 Time Window Manually
  const flushWindow = async () => {
    setLoading(true);
    try {
      const res = await fetch('/api/e2/summarize', { method: 'POST' });
      const data = await res.json();
      if (data.success) {
        setActionMessage(`✓ E2 Time window closed. ${data.summariesCount} summaries generated and evaluated by E3.`);
        await refreshData();
      }
    } catch (err) {
      setActionMessage(`✗ Flush failed: ${err.message}`);
    } finally {
      setLoading(false);
    }
  };

  // Reset System State
  const resetSystem = async () => {
    if (!confirm('Are you sure you want to clear all logs, summaries, and alerts?')) return;
    setLoading(true);
    try {
      await fetch('/api/reset', { method: 'POST' });
      setActionMessage('✓ System database and pipeline reset.');
      await refreshData();
    } catch (err) {
      setActionMessage(`✗ Reset failed: ${err.message}`);
    } finally {
      setLoading(false);
    }
  };

  // Transition Alert State
  const handleAlertAction = async (alertId, action) => {
    try {
      const res = await fetch('/api/e4/alerts', {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ alertId, action, userId: 1 })
      });
      const data = await res.json();
      if (data.success) {
        setActionMessage(`✓ Alert #${alertId} updated: ${action.toUpperCase()}`);
        await refreshData();
      }
    } catch (err) {
      setActionMessage(`✗ Alert action failed: ${err.message}`);
    }
  };

  // 20 Suspicious Activities Reference
  const activitiesList = [
    { id: 'ACT-01', name: 'Horizontal Port Scan (>15 Ports)', cat: 'Reconnaissance', desc: 'Single IP scans >15 distinct ports within window.' },
    { id: 'ACT-02', name: 'SYN Flood / Half-Open DoS', cat: 'Denial of Service', desc: 'High rate of TCP SYN packets with no completion.' },
    { id: 'ACT-03', name: 'UDP Flood / Bandwidth Exhaustion', cat: 'Denial of Service', desc: 'Rapid stream of high-volume UDP datagrams.' },
    { id: 'ACT-04', name: 'ICMP Echo Ping Flood', cat: 'Denial of Service', desc: 'Overwhelming volume of ICMP echo requests.' },
    { id: 'ACT-05', name: 'Vertical Port Scan (Common Services)', cat: 'Reconnaissance', desc: 'Probing standard service ports (21, 22, 80, 443, 3306).' },
    { id: 'ACT-06', name: 'Horizontal Subnet Sweep', cat: 'Reconnaissance', desc: 'Probing port 445 across multiple subnet hosts.' },
    { id: 'ACT-07', name: 'Database Direct Access Probe', cat: 'Reconnaissance', desc: 'Unauthorized probe targeting MySQL port 3306.' },
    { id: 'ACT-08', name: 'SSH Login Brute-Force Scan', cat: 'Reconnaissance', desc: 'Repeated failed logins to SSH port 22.' },
    { id: 'ACT-09', name: 'Insecure Telnet Management Probe', cat: 'Reconnaissance', desc: 'Attempting connection to plaintext Telnet port 23.' },
    { id: 'ACT-10', name: 'Remote Desktop (RDP) Probe', cat: 'Reconnaissance', desc: 'Probing Windows Remote Desktop port 3389.' },
    { id: 'ACT-11', name: 'DNS Query Burst Anomaly', cat: 'DNS / Protocol', desc: 'Rapid burst of queries to DNS port 53.' },
    { id: 'ACT-12', name: 'DNS Tunneling / Exfiltration', cat: 'DNS / Protocol', desc: 'Base64 encoded payload smuggling via DNS queries.' },
    { id: 'ACT-13', name: 'Admin Web Portal Hunting', cat: 'Web Anomaly', desc: 'Scanning web targets like /admin and /wp-login.' },
    { id: 'ACT-14', name: 'Unencrypted FTP Transmission', cat: 'Protocol Anomaly', desc: 'Plaintext file transfer attempt over port 21.' },
    { id: 'ACT-15', name: 'Off-Hours Suspicious Activity', cat: 'Policy Anomaly', desc: 'Heavy outbound data transfer at 3:15 AM.' },
    { id: 'ACT-16', name: 'Rogue Access Point Beacon', cat: 'Wireless 802.11', desc: 'Unauthorized AP broadcasting fake campus SSID.' },
    { id: 'ACT-17', name: '802.11 Deauth Flood Attack', cat: 'Wireless 802.11', desc: 'Spoofed deauth frames to force client disconnects.' },
    { id: 'ACT-18', name: 'Client MAC Address Spoofing', cat: 'Wireless 802.11', desc: 'Station broadcasting with router gateway MAC.' },
    { id: 'ACT-19', name: 'Perimeter Weak-Signal Intrusion', cat: 'Wireless 802.11', desc: 'Intrusion probe with RSSI -89 dBm outside campus.' },
    { id: 'ACT-20', name: 'WPA2/WPA3 Association Flood', cat: 'Wireless 802.11', desc: 'Rapid association failures indicating dictionary attack.' }
  ];

  return (
    <div style={{ padding: '24px', maxWidth: '1400px', margin: '0 auto' }}>
      <Head>
        <title>Wireless Network Traffic Monitor & Alerting System | Team 6</title>
      </Head>

      {/* Top Header */}
      <header style={{ marginBottom: '24px', borderBottom: '1px solid var(--border-color)', paddingBottom: '16px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <div>
            <h1 style={{ fontSize: '24px', fontWeight: '700', color: '#f8fafc', display: 'flex', alignItems: 'center', gap: '10px' }}>
              🛡️ Wireless Network Traffic Monitoring & Alerting System
            </h1>
            <p style={{ color: 'var(--text-muted)', fontSize: '14px', marginTop: '4px' }}>
              Team 6 Architecture: E1 (Capture & Clean) → E2 (Worker Model & Concurrency) → E3 (Rule Detection) → E4 (Storage & Dashboard)
            </p>
          </div>

          <div style={{ display: 'flex', gap: '12px', alignItems: 'center' }}>
            <label style={{ fontSize: '13px', color: 'var(--text-muted)', display: 'flex', alignItems: 'center', gap: '6px' }}>
              <input
                type="checkbox"
                checked={autoRefresh}
                onChange={(e) => setAutoRefresh(e.target.checked)}
              />
              Auto-refresh (2.5s)
            </label>
            <button
              onClick={refreshData}
              style={{ background: 'var(--bg-secondary)', border: '1px solid var(--border-color)', color: '#fff', padding: '6px 12px' }}
            >
              🔄 Refresh
            </button>
            <button
              onClick={resetSystem}
              style={{ background: 'rgba(239, 68, 68, 0.2)', border: '1px solid rgba(239, 68, 68, 0.4)', color: '#f87171', padding: '6px 12px' }}
            >
              🗑️ Clear Database
            </button>
          </div>
        </div>

        {/* Engine Pipeline Architecture Indicator */}
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '12px', marginTop: '16px' }}>
          <div style={{ background: '#131d31', border: '1px solid #1e3a5f', padding: '12px', borderRadius: '8px' }}>
            <div style={{ fontSize: '11px', color: '#38bdf8', fontWeight: '700' }}>ENGINE 1</div>
            <div style={{ fontWeight: '600', fontSize: '14px', color: '#f8fafc' }}>Capture & Clean</div>
            <div style={{ fontSize: '12px', color: '#94a3b8', marginTop: '4px' }}>
              BPF filter drops unwanted traffic. Parses 8 structured fields, validates & deduplicates.
            </div>
            <div style={{ fontSize: '12px', color: '#38bdf8', marginTop: '6px', fontWeight: '500' }}>
              Clean Sent: {statusData?.engines?.e1?.stats?.cleanEventsSent || 0}
            </div>
          </div>

          <div style={{ background: '#131d31', border: '1px solid #1e3a5f', padding: '12px', borderRadius: '8px' }}>
            <div style={{ fontSize: '11px', color: '#a855f7', fontWeight: '700' }}>ENGINE 2 (Multithreading)</div>
            <div style={{ fontWeight: '600', fontSize: '14px', color: '#f8fafc' }}>Worker Model</div>
            <div style={{ fontSize: '12px', color: '#94a3b8', marginTop: '4px' }}>
              Bounded FIFO queue. 4 worker threads update lock-protected counters per IP. 5s window timer.
            </div>
            <div style={{ fontSize: '12px', color: '#a855f7', marginTop: '6px', fontWeight: '500' }}>
              Queue: {statusData?.engines?.e2?.queueSize || 0} | Summaries: {statusData?.engines?.e2?.stats?.summariesGeneratedCount || 0}
            </div>
          </div>

          <div style={{ background: '#131d31', border: '1px solid #1e3a5f', padding: '12px', borderRadius: '8px' }}>
            <div style={{ fontSize: '11px', color: '#f59e0b', fontWeight: '700' }}>ENGINE 3</div>
            <div style={{ fontWeight: '600', fontSize: '14px', color: '#f8fafc' }}>Rule Detection</div>
            <div style={{ fontSize: '12px', color: '#94a3b8', marginTop: '4px' }}>
              Compares summaries against rules (&gt;15 ports = port scan, DoS, brute force) + 20 activities.
            </div>
            <div style={{ fontSize: '12px', color: '#f59e0b', marginTop: '6px', fontWeight: '500' }}>
              Alerts Raised: {statusData?.counts?.totalAlerts || 0}
            </div>
          </div>

          <div style={{ background: '#131d31', border: '1px solid #1e3a5f', padding: '12px', borderRadius: '8px' }}>
            <div style={{ fontSize: '11px', color: '#10b981', fontWeight: '700' }}>ENGINE 4</div>
            <div style={{ fontWeight: '600', fontSize: '14px', color: '#f8fafc' }}>Storage & Dashboard</div>
            <div style={{ fontSize: '12px', color: '#94a3b8', marginTop: '4px' }}>
              Persists logs, summaries, alerts with indexes. Serves API endpoints and Next.js UI.
            </div>
            <div style={{ fontSize: '12px', color: '#10b981', marginTop: '6px', fontWeight: '500' }}>
              Stored Logs: {statusData?.counts?.totalLogs || 0} | Summaries: {statusData?.counts?.totalSummaries || 0}
            </div>
          </div>
        </div>
      </header>

      {/* Action status message banner */}
      {actionMessage && (
        <div style={{ background: '#1e293b', border: '1px solid var(--accent-blue)', color: '#38bdf8', padding: '10px 16px', borderRadius: '6px', marginBottom: '20px', fontSize: '13px' }}>
          {actionMessage}
        </div>
      )}

      {/* Interactive Attack & Simulation Controls */}
      <section style={{ background: 'var(--bg-card)', border: '1px solid var(--border-color)', borderRadius: '8px', padding: '16px', marginBottom: '24px' }}>
        <h2 style={{ fontSize: '15px', fontWeight: '600', marginBottom: '12px', color: '#f8fafc', display: 'flex', alignItems: 'center', gap: '8px' }}>
          ⚡ Simulation & Testing Workbench
        </h2>

        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '10px', alignItems: 'center' }}>
          <button
            onClick={() => runSimulation('port_scan')}
            disabled={loading}
            style={{ background: '#ef4444', color: '#fff', padding: '8px 14px' }}
          >
            🚨 Simulate Port Scan (&gt;15 Ports)
          </button>

          <button
            onClick={() => runSimulation('dos_flood')}
            disabled={loading}
            style={{ background: '#f59e0b', color: '#fff', padding: '8px 14px' }}
          >
            ⚡ Simulate High Traffic Flood (120 Pkts)
          </button>

          <button
            onClick={() => runSimulation('failed_probe')}
            disabled={loading}
            style={{ background: '#8b5cf6', color: '#fff', padding: '8px 14px' }}
          >
            🔒 Simulate SSH Failed Probes (15 Attempts)
          </button>

          <button
            onClick={() => runSimulation('normal_traffic')}
            disabled={loading}
            style={{ background: '#10b981', color: '#fff', padding: '8px 14px' }}
          >
            🌐 Simulate Normal Campus Traffic
          </button>

          <button
            onClick={() => runSimulation('campus_dataset')}
            disabled={loading}
            style={{ background: '#0284c7', color: '#fff', padding: '8px 14px' }}
          >
            📂 Ingest Campus Demonstration CSV
          </button>

          <button
            onClick={flushWindow}
            disabled={loading}
            style={{ background: '#334155', color: '#38bdf8', border: '1px solid #38bdf8', padding: '8px 14px' }}
          >
            ⏱️ Flush E2 Window Now
          </button>
        </div>

        {/* 20 Suspicious Activities Selector */}
        <div style={{ marginTop: '14px', paddingTop: '14px', borderTop: '1px solid #263347', display: 'flex', alignItems: 'center', gap: '12px' }}>
          <span style={{ fontSize: '13px', color: 'var(--text-muted)' }}>Inject from 20 Explainable Suspicious Activities:</span>
          <select
            value={selectedActivity}
            onChange={(e) => setSelectedActivity(e.target.value)}
            style={{ minWidth: '380px' }}
          >
            {activitiesList.map(act => (
              <option key={act.id} value={act.id}>
                {act.id}: {act.name} ({act.cat})
              </option>
            ))}
          </select>
          <button
            onClick={() => runSimulation('suspicious_activity', selectedActivity)}
            disabled={loading}
            style={{ background: '#4f46e5', color: '#fff', padding: '8px 16px' }}
          >
            ▶️ Run Selected Activity
          </button>
        </div>
      </section>

      {/* Telemetry Stat Cards */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(5, 1fr)', gap: '16px', marginBottom: '24px' }}>
        <div style={{ background: 'var(--bg-card)', border: '1px solid var(--border-color)', padding: '16px', borderRadius: '8px' }}>
          <div style={{ color: 'var(--text-muted)', fontSize: '12px' }}>Total Ingested Logs</div>
          <div style={{ fontSize: '28px', fontWeight: '700', color: '#f8fafc', marginTop: '4px' }}>
            {statusData?.counts?.totalLogs || 0}
          </div>
          <div style={{ fontSize: '11px', color: '#10b981', marginTop: '4px' }}>Stored in E4 Database</div>
        </div>

        <div style={{ background: 'var(--bg-card)', border: '1px solid var(--border-color)', padding: '16px', borderRadius: '8px' }}>
          <div style={{ color: 'var(--text-muted)', fontSize: '12px' }}>E2 Window Summaries</div>
          <div style={{ fontSize: '28px', fontWeight: '700', color: '#38bdf8', marginTop: '4px' }}>
            {statusData?.counts?.totalSummaries || 0}
          </div>
          <div style={{ fontSize: '11px', color: '#38bdf8', marginTop: '4px' }}>Per Source IP Windows</div>
        </div>

        <div style={{ background: 'var(--bg-card)', border: '1px solid var(--border-color)', padding: '16px', borderRadius: '8px' }}>
          <div style={{ color: 'var(--text-muted)', fontSize: '12px' }}>Total Security Alerts</div>
          <div style={{ fontSize: '28px', fontWeight: '700', color: '#f59e0b', marginTop: '4px' }}>
            {statusData?.counts?.totalAlerts || 0}
          </div>
          <div style={{ fontSize: '11px', color: '#f59e0b', marginTop: '4px' }}>Generated by E3 Rules</div>
        </div>

        <div style={{ background: 'var(--bg-card)', border: '1px solid var(--border-color)', padding: '16px', borderRadius: '8px' }}>
          <div style={{ color: 'var(--text-muted)', fontSize: '12px' }}>Critical Alerts</div>
          <div style={{ fontSize: '28px', fontWeight: '700', color: '#ef4444', marginTop: '4px' }}>
            {statusData?.counts?.criticalAlerts || 0}
          </div>
          <div style={{ fontSize: '11px', color: '#ef4444', marginTop: '4px' }}>Port Scans & Exploits</div>
        </div>

        <div style={{ background: 'var(--bg-card)', border: '1px solid var(--border-color)', padding: '16px', borderRadius: '8px' }}>
          <div style={{ color: 'var(--text-muted)', fontSize: '12px' }}>E2 Queue & Workers</div>
          <div style={{ fontSize: '28px', fontWeight: '700', color: '#a855f7', marginTop: '4px' }}>
            {statusData?.engines?.e2?.queueSize || 0}
          </div>
          <div style={{ fontSize: '11px', color: '#a855f7', marginTop: '4px' }}>4 Concurrent Workers Active</div>
        </div>
      </div>

      {/* Tabs Navigation */}
      <div style={{ display: 'flex', borderBottom: '1px solid var(--border-color)', marginBottom: '16px' }}>
        <button
          onClick={() => setActiveTab('alerts')}
          style={{
            background: 'transparent',
            padding: '10px 20px',
            color: activeTab === 'alerts' ? 'var(--accent-blue)' : 'var(--text-muted)',
            borderBottom: activeTab === 'alerts' ? '2px solid var(--accent-blue)' : 'none',
            borderRadius: 0,
            fontSize: '14px',
            fontWeight: '600'
          }}
        >
          🚨 Security Alerts ({alerts.length})
        </button>

        <button
          onClick={() => setActiveTab('summaries')}
          style={{
            background: 'transparent',
            padding: '10px 20px',
            color: activeTab === 'summaries' ? 'var(--accent-blue)' : 'var(--text-muted)',
            borderBottom: activeTab === 'summaries' ? '2px solid var(--accent-blue)' : 'none',
            borderRadius: 0,
            fontSize: '14px',
            fontWeight: '600'
          }}
        >
          📊 E2 Window Summaries ({summaries.length})
        </button>

        <button
          onClick={() => setActiveTab('logs')}
          style={{
            background: 'transparent',
            padding: '10px 20px',
            color: activeTab === 'logs' ? 'var(--accent-blue)' : 'var(--text-muted)',
            borderBottom: activeTab === 'logs' ? '2px solid var(--accent-blue)' : 'none',
            borderRadius: 0,
            fontSize: '14px',
            fontWeight: '600'
          }}
        >
          📜 Raw Structured Logs ({logs.length})
        </button>

        <button
          onClick={() => setActiveTab('catalog')}
          style={{
            background: 'transparent',
            padding: '10px 20px',
            color: activeTab === 'catalog' ? 'var(--accent-blue)' : 'var(--text-muted)',
            borderBottom: activeTab === 'catalog' ? '2px solid var(--accent-blue)' : 'none',
            borderRadius: 0,
            fontSize: '14px',
            fontWeight: '600'
          }}
        >
          🧠 20 Suspicious Activities Reference
        </button>
      </div>

      {/* Tab 1: Security Alerts Table */}
      {activeTab === 'alerts' && (
        <div style={{ background: 'var(--bg-card)', border: '1px solid var(--border-color)', borderRadius: '8px', overflow: 'hidden' }}>
          {alerts.length === 0 ? (
            <div style={{ padding: '40px', textAlign: 'center', color: 'var(--text-muted)' }}>
              No alerts generated yet. Click one of the simulation buttons above to inject traffic!
            </div>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Severity</th>
                  <th>Rule Type</th>
                  <th>Source IP</th>
                  <th>Description</th>
                  <th>Status</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {alerts.map(a => {
                  const sevClass = `badge-${a.severity.toLowerCase()}`;
                  return (
                    <tr key={a.alert_id}>
                      <td style={{ fontWeight: '600' }}>#{a.alert_id}</td>
                      <td>
                        <span className={`badge ${sevClass}`}>{a.severity}</span>
                      </td>
                      <td style={{ fontWeight: '500' }}>{a.alert_type}</td>
                      <td style={{ fontFamily: 'monospace', color: '#38bdf8' }}>{a.source_ip}</td>
                      <td style={{ maxWidth: '450px' }}>{a.description}</td>
                      <td>
                        <span className={`badge badge-${a.status.toLowerCase()}`}>{a.status}</span>
                      </td>
                      <td>
                        <div style={{ display: 'flex', gap: '6px' }}>
                          {a.status === 'STORED' && (
                            <button
                              onClick={() => handleAlertAction(a.alert_id, 'view')}
                              style={{ background: '#6366f1', color: '#fff', padding: '4px 8px', fontSize: '11px' }}
                            >
                              Mark Viewed
                            </button>
                          )}
                          {a.status !== 'CLOSED' && (
                            <button
                              onClick={() => handleAlertAction(a.alert_id, 'close')}
                              style={{ background: '#334155', color: '#94a3b8', padding: '4px 8px', fontSize: '11px' }}
                            >
                              Close Alert
                            </button>
                          )}
                          {a.status === 'CLOSED' && (
                            <span style={{ fontSize: '11px', color: '#64748b' }}>Resolved</span>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      )}

      {/* Tab 2: E2 Window Summaries Table */}
      {activeTab === 'summaries' && (
        <div style={{ background: 'var(--bg-card)', border: '1px solid var(--border-color)', borderRadius: '8px', overflow: 'hidden' }}>
          {summaries.length === 0 ? (
            <div style={{ padding: '40px', textAlign: 'center', color: 'var(--text-muted)' }}>
              No window summaries produced yet. Ingest packets and wait for the timer or click &quot;Flush E2 Window Now&quot;.
            </div>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Source IP</th>
                  <th>Distinct Ports</th>
                  <th>Total Connections</th>
                  <th>Bytes</th>
                  <th>Failed Conns</th>
                  <th>Window</th>
                  <th>Formatted E2 Output</th>
                </tr>
              </thead>
              <tbody>
                {summaries.map(s => {
                  const isHighPorts = s.distinct_ports > 15;
                  const isHighConns = s.connections > 100;
                  return (
                    <tr key={s.summary_id} style={{ background: isHighPorts ? 'rgba(239, 68, 68, 0.08)' : 'transparent' }}>
                      <td style={{ fontFamily: 'monospace', color: '#38bdf8', fontWeight: '600' }}>{s.source_ip}</td>
                      <td>
                        <span style={{ fontWeight: '700', color: isHighPorts ? '#ef4444' : '#f8fafc' }}>
                          {s.distinct_ports} {isHighPorts && '⚠️ (&gt;15)'}
                        </span>
                      </td>
                      <td>
                        <span style={{ fontWeight: '700', color: isHighConns ? '#f59e0b' : '#f8fafc' }}>
                          {s.connections} {isHighConns && '⚠️ (&gt;100)'}
                        </span>
                      </td>
                      <td>{(s.bytes / 1024).toFixed(1)} KB</td>
                      <td>
                        <span style={{ color: s.failed_connections > 5 ? '#f87171' : 'inherit' }}>
                          {s.failed_connections}
                        </span>
                      </td>
                      <td><span className="badge badge-status">{s.window}</span></td>
                      <td style={{ fontFamily: 'monospace', fontSize: '12px', color: '#cbd5e1' }}>
                        {s.formatted}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      )}

      {/* Tab 3: Raw Logs Table */}
      {activeTab === 'logs' && (
        <div style={{ background: 'var(--bg-card)', border: '1px solid var(--border-color)', borderRadius: '8px', overflow: 'hidden' }}>
          <div style={{ padding: '12px 16px', borderBottom: '1px solid var(--border-color)', display: 'flex', gap: '12px', alignItems: 'center' }}>
            <input
              type="text"
              placeholder="Search by IP, port, protocol or keyword..."
              value={logSearch}
              onChange={(e) => setLogSearch(e.target.value)}
              style={{ flex: 1 }}
            />
            <span style={{ fontSize: '12px', color: 'var(--text-muted)' }}>Showing up to 50 latest records</span>
          </div>

          {logs.length === 0 ? (
            <div style={{ padding: '40px', textAlign: 'center', color: 'var(--text-muted)' }}>
              No logs found matching search.
            </div>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Time</th>
                  <th>Source IP : Port</th>
                  <th>Destination IP : Port</th>
                  <th>Proto</th>
                  <th>Bytes</th>
                  <th>State</th>
                  <th>Message / Payload</th>
                </tr>
              </thead>
              <tbody>
                {logs.map(l => (
                  <tr key={l.log_id}>
                    <td>#{l.log_id}</td>
                    <td style={{ color: 'var(--text-muted)', fontSize: '12px' }}>
                      {new Date(l.event_time).toLocaleTimeString()}
                    </td>
                    <td style={{ fontFamily: 'monospace', color: '#38bdf8' }}>
                      {l.source_ip}:{l.source_port}
                    </td>
                    <td style={{ fontFamily: 'monospace', color: '#cbd5e1' }}>
                      {l.destination_ip}:{l.destination_port}
                    </td>
                    <td><span className="badge badge-status">{l.protocol}</span></td>
                    <td>{l.packet_size} B</td>
                    <td>
                      <span className={`badge ${l.connection_state === 'FAILED' ? 'badge-critical' : 'badge-low'}`}>
                        {l.connection_state || 'ESTABLISHED'}
                      </span>
                    </td>
                    <td style={{ maxWidth: '300px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', fontSize: '12px', color: '#94a3b8' }}>
                      {l.message}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {/* Tab 4: 20 Suspicious Activities Reference */}
      {activeTab === 'catalog' && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: '16px' }}>
          {activitiesList.map(act => (
            <div key={act.id} style={{ background: 'var(--bg-card)', border: '1px solid var(--border-color)', borderRadius: '8px', padding: '16px' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
                <span style={{ fontWeight: '700', color: '#38bdf8' }}>{act.id}</span>
                <span className="badge badge-status">{act.cat}</span>
              </div>
              <div style={{ fontWeight: '600', fontSize: '15px', color: '#f8fafc', marginBottom: '6px' }}>
                {act.name}
              </div>
              <div style={{ fontSize: '13px', color: 'var(--text-muted)', marginBottom: '12px' }}>
                {act.desc}
              </div>
              <button
                onClick={() => runSimulation('suspicious_activity', act.id)}
                disabled={loading}
                style={{ background: '#3b82f6', color: '#fff', padding: '6px 12px', fontSize: '12px', width: '100%' }}
              >
                ▶️ Simulate {act.id}
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
