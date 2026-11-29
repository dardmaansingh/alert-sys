import { useEffect, useRef } from 'react';
import { gsap } from 'gsap';
import styles from '../styles/components/AlertStream.module.css';

const SEV_ORDER = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };

function formatAgo(ts) {
  if (!ts) return '';
  const diff = Math.floor((Date.now() - new Date(ts).getTime()) / 1000);
  if (diff < 60)  return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff/60)}m ago`;
  return `${Math.floor(diff/3600)}h ago`;
}

function AlertRow({ alert, onView, onClose }) {
  const rowRef = useRef(null);
  const sev = (alert.severity || 'LOW').toLowerCase();

  // Animate in on mount
  useEffect(() => {
    if (!rowRef.current) return;
    gsap.fromTo(
      rowRef.current,
      { x: 50, opacity: 0 },
      { x: 0, opacity: 1, duration: 0.38, ease: 'power2.out' }
    );
  }, []);

  const handleClose = () => {
    if (!rowRef.current) { onClose(alert.alert_id); return; }
    gsap.to(rowRef.current, {
      x: -40, opacity: 0,
      height: 0, paddingTop: 0, paddingBottom: 0, marginBottom: 0,
      duration: 0.28, ease: 'power2.in',
      onComplete: () => onClose(alert.alert_id)
    });
  };

  return (
    <div ref={rowRef} className={`${styles.row} ${styles[`sev-${sev}`]}`}>
      {/* Left severity bar */}
      <div className={`${styles.sevBar} ${styles[`bar-${sev}`]}`} />

      {/* Badge */}
      <span className={`badge badge-${sev}`}>{alert.severity}</span>

      {/* Rule type */}
      <span className={styles.ruleType}>
        {(alert.alert_type || alert.rule_type || 'UNKNOWN').replace(/_/g, ' ')}
      </span>

      {/* Source IP */}
      <span className={styles.ip}>{alert.source_ip}</span>

      {/* Description */}
      <span className={styles.desc}>{alert.description}</span>

      {/* Timestamp */}
      <span className={styles.time}>{formatAgo(alert.alert_time || alert.created_at || alert.timestamp)}</span>

      {/* Status */}
      <span className={`badge badge-${(alert.status || 'stored').toLowerCase()}`}>{alert.status || 'STORED'}</span>

      {/* Actions */}
      <div className={styles.actions}>
        {alert.status === 'STORED' && (
          <button className={styles.btnView} onClick={() => onView(alert.alert_id)} title="Mark Viewed">
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/>
              <circle cx="12" cy="12" r="3"/>
            </svg>
          </button>
        )}
        {alert.status !== 'CLOSED' && (
          <button className={styles.btnClose} onClick={handleClose} title="Close Alert">
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <line x1="18" y1="6" x2="6" y2="18"/>
              <line x1="6" y1="6" x2="18" y2="18"/>
            </svg>
          </button>
        )}
      </div>
    </div>
  );
}

export default function AlertStream({ alerts, onView, onClose }) {
  // Sort: CRITICAL → HIGH → MEDIUM → LOW, then newest first within group
  const sorted = [...alerts].sort((a, b) => {
    const sevDiff = (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9);
    if (sevDiff !== 0) return sevDiff;
    return new Date(b.created_at || b.timestamp || 0) - new Date(a.created_at || a.timestamp || 0);
  });

  return (
    <div className={styles.container}>
      <div className="card-header">
        <span className="card-title">
          <span style={{ color: '#EF4444' }}>◉</span>
          LIVE ALERT STREAM
          <span className={styles.count}>{alerts.length}</span>
        </span>
        <div className={styles.headerMeta}>
          <span className={styles.severityLegend}>
            <span className={styles.dot} style={{ background: '#EF4444' }}/>CRITICAL
            <span className={styles.dot} style={{ background: '#F59E0B' }}/>HIGH
            <span className={styles.dot} style={{ background: '#3B82F6' }}/>MEDIUM
          </span>
          <span className="label">E3 → E4 PIPELINE</span>
        </div>
      </div>

      {/* Column headers */}
      <div className={styles.colHeaders}>
        <span />
        <span>SEV</span>
        <span>RULE TYPE</span>
        <span>SOURCE IP</span>
        <span>DESCRIPTION</span>
        <span>TIME</span>
        <span>STATUS</span>
        <span>ACTION</span>
      </div>

      <div className={styles.streamBody}>
        {sorted.length === 0 ? (
          <div className={styles.empty}>
            <span style={{ color: '#00FF87' }}>●</span> ALL CLEAR — No threats detected
          </div>
        ) : (
          sorted.map(a => (
            <AlertRow
              key={a.alert_id}
              alert={a}
              onView={onView}
              onClose={onClose}
            />
          ))
        )}
      </div>
    </div>
  );
}
