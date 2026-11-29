'use client';
import { useState, useMemo } from 'react';
import styles from '../styles/components/RawLogTable.module.css';

const ROWS_PER_PAGE = 25;

const STATE_META = {
  ESTABLISHED: { label: 'ESTABLISHED', cls: 'stateEstablished' },
  FAILED:      { label: 'FAILED',      cls: 'stateFailed'      },
  NEW:         { label: 'NEW',         cls: 'stateNew'         },
  CLOSED:      { label: 'CLOSED',      cls: 'stateClosed'      },
};

function StateBadge({ state }) {
  const meta = STATE_META[state] || { label: state || '—', cls: 'stateNew' };
  return <span className={`${styles.stateBadge} ${styles[meta.cls]}`}>{meta.label}</span>;
}

function getField(row, primary, fallback) {
  return row[primary] !== undefined ? row[primary] : row[fallback];
}

function sortData(data, key, dir) {
  return [...data].sort((a, b) => {
    let av, bv;
    if (key === 'bytes') {
      av = Number(getField(a, 'packet_size', 'bytes')) || 0;
      bv = Number(getField(b, 'packet_size', 'bytes')) || 0;
    } else if (key === 'time') {
      av = new Date(getField(a, 'event_time', 'time')).getTime() || 0;
      bv = new Date(getField(b, 'event_time', 'time')).getTime() || 0;
    } else {
      av = a[key] || '';
      bv = b[key] || '';
    }
    if (av < bv) return dir === 'asc' ? -1 : 1;
    if (av > bv) return dir === 'asc' ? 1 : -1;
    return 0;
  });
}

export default function RawLogTable({ logs = [] }) {
  const [query, setQuery]   = useState('');
  const [page, setPage]     = useState(1);
  const [sortKey, setSortKey] = useState('time');
  const [sortDir, setSortDir] = useState('desc');

  const filtered = useMemo(() => {
    const q = query.toLowerCase().trim();
    if (!q) return logs;
    return logs.filter(r => {
      const srcIp = getField(r, 'source_ip', 'src_ip') || '';
      const dstIp = getField(r, 'destination_ip', 'dst_ip') || '';
      const srcPort = String(getField(r, 'source_port', 'src_port') || '');
      const dstPort = String(getField(r, 'destination_port', 'dst_port') || '');
      const proto = r.protocol || '';
      return (
        srcIp.toLowerCase().includes(q) ||
        dstIp.toLowerCase().includes(q) ||
        srcPort.includes(q) ||
        dstPort.includes(q) ||
        proto.toLowerCase().includes(q)
      );
    });
  }, [logs, query]);

  const sorted = useMemo(() => sortData(filtered, sortKey, sortDir), [filtered, sortKey, sortDir]);

  const totalPages = Math.max(1, Math.ceil(sorted.length / ROWS_PER_PAGE));
  const safePage   = Math.min(page, totalPages);
  const slice      = sorted.slice((safePage - 1) * ROWS_PER_PAGE, safePage * ROWS_PER_PAGE);

  function toggleSort(key) {
    if (sortKey === key) setSortDir(d => d === 'asc' ? 'desc' : 'asc');
    else { setSortKey(key); setSortDir('desc'); }
  }

  function SortIcon({ col }) {
    if (sortKey !== col) return <span className={styles.sortIcon}>↕</span>;
    return <span className={`${styles.sortIcon} ${styles.sortActive}`}>{sortDir === 'asc' ? '↑' : '↓'}</span>;
  }

  function formatTime(ts) {
    if (!ts) return '—';
    try { return new Date(ts).toLocaleTimeString(); } catch { return ts; }
  }

  return (
    <section className={styles.section}>
      <div className={styles.header}>
        <div className={styles.titleRow}>
          <span className={styles.accentDot} />
          <h2 className={styles.title}>Raw Event Log</h2>
          <span className={styles.count}>{filtered.length} events</span>
        </div>
        <input
          className={styles.search}
          placeholder="Filter by IP, port, or protocol…"
          value={query}
          onChange={e => { setQuery(e.target.value); setPage(1); }}
        />
      </div>

      <div className={styles.tableWrap}>
        <table className={styles.table}>
          <thead>
            <tr>
              <th className={styles.th}>#</th>
              <th className={`${styles.th} ${styles.sortable}`} onClick={() => toggleSort('time')}>
                TIME <SortIcon col="time" />
              </th>
              <th className={styles.th}>SRC IP:PORT</th>
              <th className={styles.th}>DST IP:PORT</th>
              <th className={`${styles.th} ${styles.sortable}`} onClick={() => toggleSort('protocol')}>
                PROTO <SortIcon col="protocol" />
              </th>
              <th className={`${styles.th} ${styles.sortable}`} onClick={() => toggleSort('bytes')}>
                BYTES <SortIcon col="bytes" />
              </th>
              <th className={styles.th}>STATE</th>
              <th className={styles.th}>MSG</th>
            </tr>
          </thead>
          <tbody>
            {slice.length === 0 ? (
              <tr>
                <td colSpan={8} className={styles.empty}>No events matching filter</td>
              </tr>
            ) : slice.map((row, i) => {
              const rowId = getField(row, 'log_id', 'id') || (safePage - 1) * ROWS_PER_PAGE + i + 1;
              const ts = getField(row, 'event_time', 'time');
              const srcIp = getField(row, 'source_ip', 'src_ip') || '—';
              const srcPort = getField(row, 'source_port', 'src_port') ?? '?';
              const dstIp = getField(row, 'destination_ip', 'dst_ip') || '—';
              const dstPort = getField(row, 'destination_port', 'dst_port') ?? '?';
              const bytes = Number(getField(row, 'packet_size', 'bytes')) || 0;
              return (
              <tr key={rowId} className={styles.row}>
                <td className={styles.td}><span className={styles.idBadge}>{rowId}</span></td>
                <td className={`${styles.td} ${styles.mono}`}>{formatTime(ts)}</td>
                <td className={`${styles.td} ${styles.mono} ${styles.ipCell}`}>{srcIp}:{srcPort}</td>
                <td className={`${styles.td} ${styles.mono} ${styles.ipCell}`}>{dstIp}:{dstPort}</td>
                <td className={styles.td}><span className={`${styles.protoBadge} ${styles['proto_' + (row.protocol || 'unk').toLowerCase()]}`}>{(row.protocol || 'UNK').toUpperCase()}</span></td>
                <td className={`${styles.td} ${styles.mono} ${styles.bytes}`}>{bytes.toLocaleString()}</td>
                <td className={styles.td}><StateBadge state={row.connection_state} /></td>
                <td className={`${styles.td} ${styles.msg}`}>{row.message || '—'}</td>
              </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {totalPages > 1 && (
        <div className={styles.pagination}>
          <button className={styles.pgBtn} disabled={safePage === 1} onClick={() => setPage(1)}>«</button>
          <button className={styles.pgBtn} disabled={safePage === 1} onClick={() => setPage(p => p - 1)}>‹</button>
          <span className={styles.pgInfo}>Page {safePage} / {totalPages}</span>
          <button className={styles.pgBtn} disabled={safePage === totalPages} onClick={() => setPage(p => p + 1)}>›</button>
          <button className={styles.pgBtn} disabled={safePage === totalPages} onClick={() => setPage(totalPages)}>»</button>
        </div>
      )}
    </section>
  );
}
