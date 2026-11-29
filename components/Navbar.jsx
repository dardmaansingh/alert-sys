import styles from '../styles/components/Navbar.module.css';

// E1=cyan, E2=purple, E3=amber, E4=green
const ENGINE_COLORS = {
  E1: '#00D4FF',
  E2: '#8B5CF6',
  E3: '#F59E0B',
  E4: '#00FF87'
};

export default function Navbar({ engineStats, uptime, liveCount }) {
  const engines = ['E1', 'E2', 'E3', 'E4'];

  return (
    <nav className={styles.navbar}>
      {/* Left: Brand */}
      <div className={styles.brand}>
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#00D4FF" strokeWidth="2">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
        </svg>
        <span className={styles.brandName}>NETWORK<span style={{ color: '#00D4FF' }}>MONITOR</span></span>
        <span className={styles.teamBadge}>TEAM 6</span>
      </div>

      {/* Center: Engine Pipeline */}
      <div className={styles.pipeline}>
        {engines.map((eng, i) => (
          <div key={eng} className={styles.pipelineUnit}>
            <div
              className={styles.engineDot}
              style={{ '--dot-color': ENGINE_COLORS[eng] }}
              title={`Engine ${eng}`}
            />
            <span className={styles.engineLabel} style={{ color: ENGINE_COLORS[eng] }}>{eng}</span>
            {i < 3 && <span className={styles.pipelineArrow}>→</span>}
          </div>
        ))}
      </div>

      {/* Right: Status */}
      <div className={styles.status}>
        <div className={styles.liveChip}>
          <span className={styles.liveDot} />
          LIVE
        </div>
        <div className={styles.uptimeBlock}>
          <span className={styles.uptimeLabel}>UPTIME</span>
          <span className={styles.uptimeValue}>{uptime || '00:00:00'}</span>
        </div>
        <div className={styles.uptimeBlock}>
          <span className={styles.uptimeLabel}>PACKETS</span>
          <span className={styles.uptimeValue} style={{ color: '#00D4FF' }}>{liveCount || 0}</span>
        </div>
      </div>
    </nav>
  );
}
