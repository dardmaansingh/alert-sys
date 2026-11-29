import {
  AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid
} from 'recharts';
import styles from '../styles/components/Charts.module.css';

const CustomTooltip = ({ active, payload, label }) => {
  if (!active || !payload?.length) return null;
  return (
    <div className={styles.tooltip}>
      <div className={styles.tooltipTime}>{label}</div>
      {payload.map(p => (
        <div key={p.name} style={{ color: p.color }}>
          {p.name}: <strong>{p.value}</strong>
        </div>
      ))}
    </div>
  );
};

export default function TrafficChart({ data }) {
  return (
    <div className={styles.chartCard}>
      <div className="card-header">
        <span className="card-title">
          <span style={{ color: '#00D4FF' }}>◈</span>
          TRAFFIC VOLUME — 60s ROLLING WINDOW
        </span>
        <span className="label">E1 → E2 THROUGHPUT</span>
      </div>
      <div className={styles.chartBody}>
        <ResponsiveContainer width="100%" height={200}>
          <AreaChart data={data} margin={{ top: 10, right: 20, left: -20, bottom: 0 }}>
            <defs>
              <linearGradient id="gradClean" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%"  stopColor="#00D4FF" stopOpacity={0.25} />
                <stop offset="95%" stopColor="#00D4FF" stopOpacity={0} />
              </linearGradient>
              <linearGradient id="gradFlagged" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%"  stopColor="#EF4444" stopOpacity={0.25} />
                <stop offset="95%" stopColor="#EF4444" stopOpacity={0} />
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke="#1A2235" vertical={false} />
            <XAxis
              dataKey="t"
              tick={{ fill: '#334155', fontSize: 10, fontFamily: 'monospace' }}
              axisLine={false}
              tickLine={false}
            />
            <YAxis
              tick={{ fill: '#334155', fontSize: 10 }}
              axisLine={false}
              tickLine={false}
            />
            <Tooltip content={<CustomTooltip />} cursor={{ stroke: '#1E3A5F', strokeWidth: 1 }} />
            <Area
              type="monotone"
              dataKey="clean"
              name="Clean Events"
              stroke="#00D4FF"
              strokeWidth={1.5}
              fill="url(#gradClean)"
              dot={false}
            />
            <Area
              type="monotone"
              dataKey="flagged"
              name="Flagged Events"
              stroke="#EF4444"
              strokeWidth={1.5}
              fill="url(#gradFlagged)"
              dot={false}
            />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}
