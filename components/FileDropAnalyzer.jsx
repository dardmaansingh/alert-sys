import { useState, useRef, useCallback } from 'react';
import { gsap } from 'gsap';
import styles from '../styles/components/FileDropAnalyzer.module.css';

const THREAT_COLORS = {
  CRITICAL: '#EF4444',
  HIGH:     '#F59E0B',
  MEDIUM:   '#3B82F6',
  CLEAN:    '#00FF87',
};

function ScoreGauge({ score, level }) {
  const color = THREAT_COLORS[level] || '#64748B';
  const dash = 283; // circumference of r=45 circle
  const filled = (score / 100) * dash;

  return (
    <div className={styles.gaugeWrap}>
      <svg width="120" height="120" viewBox="0 0 120 120">
        <circle cx="60" cy="60" r="45" fill="none" stroke="#1A2235" strokeWidth="8" />
        <circle
          cx="60" cy="60" r="45" fill="none"
          stroke={color} strokeWidth="8"
          strokeDasharray={`${filled} ${dash}`}
          strokeLinecap="round"
          transform="rotate(-90 60 60)"
          style={{ transition: 'stroke-dasharray 0.6s ease' }}
        />
        <text x="60" y="55" textAnchor="middle" fill={color} fontSize="22" fontWeight="800" fontFamily="monospace">
          {score}
        </text>
        <text x="60" y="72" textAnchor="middle" fill="#64748B" fontSize="8" letterSpacing="2" fontFamily="monospace">
          /100
        </text>
      </svg>
      <div className={styles.gaugeLevel} style={{ color }}>{level}</div>
    </div>
  );
}

export default function FileDropAnalyzer() {
  const [isDragging, setIsDragging] = useState(false);
  const [loading, setLoading]       = useState(false);
  const [result, setResult]         = useState(null);
  const [error, setError]           = useState('');
  const dropRef = useRef(null);
  const inputRef = useRef(null);

  const analyzeFile = useCallback(async (file) => {
    setLoading(true);
    setError('');
    setResult(null);

    try {
      const content = await file.text();
      const res = await fetch('/api/analyze-file', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ filename: file.name, content })
      });
      const data = await res.json();
      if (data.success) {
        setResult(data);
        // animate drop zone out, result in
        if (dropRef.current) {
          gsap.to(dropRef.current, { opacity: 0.3, duration: 0.3 });
        }
      } else {
        setError(data.error || 'Analysis failed');
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  const handleDrop = useCallback((e) => {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files[0];
    if (file) analyzeFile(file);
  }, [analyzeFile]);

  const handleDragOver = (e) => { e.preventDefault(); setIsDragging(true); };
  const handleDragLeave = () => setIsDragging(false);

  const reset = () => {
    setResult(null);
    setError('');
    if (dropRef.current) gsap.to(dropRef.current, { opacity: 1, duration: 0.3 });
  };

  return (
    <div className={styles.container}>
      <div className="card-header">
        <span className="card-title">
          <span style={{ color: '#00D4FF' }}>⬆</span>
          FILE DROP ANALYSIS
        </span>
        <span className="label">E1 → E2 → E3 → E4 (ISOLATED PIPELINE)</span>
      </div>

      <div className={styles.body}>
        {/* Drop Zone */}
        <div
          ref={dropRef}
          className={`${styles.dropZone} ${isDragging ? styles.dragging : ''} ${loading ? styles.loading : ''}`}
          onDrop={handleDrop}
          onDragOver={handleDragOver}
          onDragLeave={handleDragLeave}
          onClick={() => !loading && inputRef.current?.click()}
        >
          <input
            ref={inputRef}
            type="file"
            accept=".csv,.log,.txt"
            style={{ display: 'none' }}
            onChange={(e) => e.target.files[0] && analyzeFile(e.target.files[0])}
          />

          {loading ? (
            <div className={styles.loadingState}>
              <div className={styles.spinner} />
              <span>Running through E1 → E2 → E3 → E4 pipeline...</span>
            </div>
          ) : (
            <div className={styles.dropContent}>
              <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke={isDragging ? '#00D4FF' : '#334155'} strokeWidth="1.5">
                <path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4"/>
                <polyline points="17 8 12 3 7 8"/>
                <line x1="12" y1="3" x2="12" y2="15"/>
              </svg>
              <span className={styles.dropLabel}>
                {isDragging ? 'DROP TO ANALYZE' : 'DROP .csv .log .txt HERE'}
              </span>
              <span className={styles.dropSub}>
                Each line: timestamp, src_ip, dst_ip, src_port, dst_port, protocol, bytes, state
              </span>
            </div>
          )}
        </div>

        {/* Error */}
        {error && (
          <div className={styles.errorMsg}>⚠ {error}</div>
        )}

        {/* Result */}
        {result && !loading && (
          <div className={styles.result}>
            <div className={styles.resultHeader}>
              <div className={styles.fileName}>{result.filename}</div>
              <button className="btn-ghost" onClick={reset}>↩ ANALYZE ANOTHER</button>
            </div>

            <div className={styles.resultGrid}>
              {/* Score gauge */}
              <ScoreGauge score={result.threatScore} level={result.threatLevel} />

              {/* Stats */}
              <div className={styles.resultStats}>
                {[
                  { label: 'TOTAL ROWS',    val: result.stats.totalRows,          col: '#E2E8F0' },
                  { label: 'CLEAN EVENTS',  val: result.stats.cleanEventsSent,    col: '#00FF87' },
                  { label: 'BPF DROPPED',   val: result.stats.droppedByBpf,       col: '#F59E0B' },
                  { label: 'DUPLICATES',    val: result.stats.duplicatesDropped,  col: '#64748B' },
                  { label: 'SUMMARIES',     val: result.stats.summaryCount,       col: '#8B5CF6' },
                  { label: 'ALERTS FOUND',  val: result.alerts.length,            col: '#EF4444' },
                ].map(item => (
                  <div key={item.label} className={styles.statRow}>
                    <span className={styles.statLabel}>{item.label}</span>
                    <span className={styles.statVal} style={{ color: item.col }}>{item.val}</span>
                  </div>
                ))}
              </div>
            </div>

            {/* File alerts */}
            {result.alerts.length > 0 && (
              <div className={styles.fileAlerts}>
                <div className={styles.fileAlertsHeader}>DETECTED THREATS IN FILE</div>
                {result.alerts.map((a, i) => {
                  const sev = (a.severity || 'low').toLowerCase();
                  return (
                    <div key={i} className={`${styles.fileAlertRow} ${styles[`falert-${sev}`]}`}>
                      <span className={`badge badge-${sev}`}>{a.severity}</span>
                      <span className={styles.faType}>{(a.alert_type || 'ALERT').replace(/_/g, ' ')}</span>
                      <span className={styles.faIp}>{a.source_ip}</span>
                      <span className={styles.faDesc}>{a.description}</span>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
