import styles from '../styles/components/E2SummaryTable.module.css';

const PORT_THRESHOLD = 15;
const CONN_THRESHOLD = 100;

function MiniBar({ value, max, color }) {
  const pct = Math.min(100, (value / max) * 100);
  return (
    <div className={styles.miniBar}>
      <div
        className={styles.miniBarFill}
        style={{ width: `${pct}%`, background: color }}
      />
      <span className={styles.miniBarVal} style={{ color }}>{value}</span>
    </div>
  );
}

export default function E2SummaryTable({ summaries }) {
  return (
    <div className={styles.container}>
      <div className="card-header">
        <span className="card-title">
          <span style={{ color: '#8B5CF6' }}>◫</span>
          E2 WINDOW SUMMARIES
        </span>
        <span className="label">PER SOURCE IP — LOCKED COUNTERS</span>
      </div>

      <div className={styles.tableWrap}>
        <table>
          <thead>
            <tr>
              <th>SOURCE IP</th>
              <th>DISTINCT PORTS</th>
              <th>CONNECTIONS</th>
              <th>BYTES</th>
              <th>FAILED</th>
              <th>WINDOW</th>
              <th>RISK</th>
            </tr>
          </thead>
          <tbody>
            {summaries.length === 0 ? (
              <tr>
                <td colSpan={7} style={{ textAlign: 'center', color: '#334155', padding: '24px' }}>
                  NO SUMMARIES YET — awaiting E2 window flush
                </td>
              </tr>
            ) : (
              summaries.map(s => {
                const isPortScan   = s.distinct_ports > PORT_THRESHOLD;
                const isHighTraffic = s.connections > CONN_THRESHOLD;
                const riskLevel = isPortScan ? 'critical' : isHighTraffic ? 'high' : 'clean';

                return (
                  <tr
                    key={s.summary_id || s.source_ip}
                    className={`${styles.row} ${styles[`row-${riskLevel}`]}`}
                  >
                    <td className={styles.ip}>{s.source_ip}</td>
                    <td>
                      <MiniBar
                        value={s.distinct_ports}
                        max={Math.max(30, s.distinct_ports)}
                        color={isPortScan ? '#EF4444' : '#8B5CF6'}
                      />
                    </td>
                    <td>
                      <MiniBar
                        value={s.connections}
                        max={Math.max(150, s.connections)}
                        color={isHighTraffic ? '#F59E0B' : '#00D4FF'}
                      />
                    </td>
                    <td className={styles.mono}>{(s.bytes / 1024).toFixed(1)} KB</td>
                    <td>
                      <span style={{ color: s.failed_connections >= 10 ? '#EF4444' : '#64748B', fontFamily: 'monospace' }}>
                        {s.failed_connections}
                      </span>
                    </td>
                    <td>
                      <span className={`badge badge-stored`}>{s.window || '—'}</span>
                    </td>
                    <td>
                      {riskLevel === 'critical' && <span className="badge badge-critical">PORT SCAN</span>}
                      {riskLevel === 'high'     && <span className="badge badge-high">HIGH TRAFFIC</span>}
                      {riskLevel === 'clean'    && <span className="badge badge-ok">NORMAL</span>}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
