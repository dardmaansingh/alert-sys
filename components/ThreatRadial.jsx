import {
  RadialBarChart, RadialBar, PolarAngleAxis,
  Tooltip, ResponsiveContainer, Legend
} from 'recharts';
import styles from '../styles/components/Charts.module.css';

const COLORS = {
  PORT_SCAN:              '#EF4444',
  HIGH_TRAFFIC:           '#F59E0B',
  FAILED_CONNECTIONS_PROBE: '#8B5CF6',
  BANDWIDTH_ABUSE:        '#3B82F6',
  HIGH_DNS_ACTIVITY:      '#00D4FF',
  OTHER:                  '#64748B',
};

export default function ThreatRadial({ alerts }) {
  // Bucket alerts by rule_type
  const buckets = {};
  for (const a of alerts) {
    const key = a.alert_type || a.rule_type || 'OTHER';
    buckets[key] = (buckets[key] || 0) + 1;
  }

  const data = Object.entries(buckets).map(([name, count]) => ({
    name,
    count,
    fill: COLORS[name] || COLORS.OTHER
  }));

  return (
    <div className={styles.chartCard}>
      <div className="card-header">
        <span className="card-title">
          <span style={{ color: '#F59E0B' }}>◉</span>
          THREAT DISTRIBUTION
        </span>
        <span className="label">{alerts.length} TOTAL ALERTS</span>
      </div>
      <div className={styles.chartBody} style={{ position: 'relative' }}>
        {data.length === 0 ? (
          <div className={styles.empty}>NO THREATS DETECTED</div>
        ) : (
          <>
            <ResponsiveContainer width="100%" height={200}>
              <RadialBarChart
                cx="50%" cy="50%"
                innerRadius="30%" outerRadius="90%"
                data={data}
                startAngle={90}
                endAngle={-270}
              >
                <PolarAngleAxis type="number" domain={[0, Math.max(...data.map(d => d.count), 1)]} tick={false} />
                <RadialBar dataKey="count" cornerRadius={3} background={{ fill: '#1A2235' }} />
                <Tooltip
                  content={({ active, payload }) =>
                    active && payload?.length ? (
                      <div className={styles.tooltip}>
                        <div style={{ color: payload[0].payload.fill, fontWeight: 700 }}>{payload[0].payload.name}</div>
                        <div>Count: <strong>{payload[0].value}</strong></div>
                      </div>
                    ) : null
                  }
                />
              </RadialBarChart>
            </ResponsiveContainer>
            {/* Legend */}
            <div className={styles.radialLegend}>
              {data.map(d => (
                <div key={d.name} className={styles.legendItem}>
                  <span className={styles.legendDot} style={{ background: d.fill }} />
                  <span className={styles.legendName}>{d.name.replace(/_/g, ' ')}</span>
                  <span className={styles.legendCount} style={{ color: d.fill }}>{d.count}</span>
                </div>
              ))}
            </div>
          </>
        )}
      </div>
    </div>
  );
}
