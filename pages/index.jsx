import { useState, useEffect, useRef, useCallback } from 'react';
import Head from 'next/head';
import { gsap } from 'gsap';
import { ScrollTrigger } from 'gsap/ScrollTrigger';

import Navbar from '../components/Navbar';
import StatCards from '../components/StatCards';
import TrafficChart from '../components/TrafficChart';
import ThreatRadial from '../components/ThreatRadial';
import AlertStream from '../components/AlertStream';
import E2SummaryTable from '../components/E2SummaryTable';
import FileDropAnalyzer from '../components/FileDropAnalyzer';
import RawLogTable from '../components/RawLogTable';
import SuspiciousGrid from '../components/SuspiciousGrid';

function formatUptime(ms) {
  const totalSec = Math.floor(ms / 1000);
  const h = String(Math.floor(totalSec / 3600)).padStart(2, '0');
  const m = String(Math.floor((totalSec % 3600) / 60)).padStart(2, '0');
  const s = String(totalSec % 60).padStart(2, '0');
  return `${h}:${m}:${s}`;
}

export default function Dashboard() {
  const [status, setStatus]       = useState(null);
  const [alerts, setAlerts]       = useState([]);
  const [summaries, setSummaries] = useState([]);
  const [logs, setLogs]           = useState([]);
  const [chartData, setChartData] = useState([]);
  const [uptime, setUptime]       = useState('00:00:00');

  const startRef = useRef(Date.now());
  const rootRef  = useRef(null);

  const fetchAll = useCallback(async () => {
    try {
      const [stRes, alRes, suRes, loRes] = await Promise.all([
        fetch('/api/status'),
        fetch('/api/e4/alerts'),
        fetch('/api/e4/summaries'),
        fetch('/api/e4/logs'),
      ]);

      const [st, al, su, lo] = await Promise.all([
        stRes.json(),
        alRes.json(),
        suRes.json(),
        loRes.json(),
      ]);

      if (st?.success) {
        setStatus(st);
        const nowLabel = new Date().toLocaleTimeString([], { hour12: false });
        const clean = st.engines?.e1?.stats?.cleanEventsSent || 0;
        const flagged = st.engines?.e3?.stats?.alertsGenerated || 0;
        setChartData(prev => [...prev, { t: nowLabel, clean, flagged }].slice(-12));
      }
      if (al?.success) setAlerts(al.alerts || []);
      if (su?.success) setSummaries(su.summaries || []);
      if (lo?.success) setLogs(lo.logs || []);
    } catch {
      // Keep polling silently on transient network error
    }
  }, []);

  // Poll E1-E4 pipeline state every 2500ms
  useEffect(() => {
    fetchAll();
    const poll = setInterval(fetchAll, 2500);
    return () => clearInterval(poll);
  }, [fetchAll]);

  // Live uptime clock
  useEffect(() => {
    const tick = setInterval(() => {
      setUptime(formatUptime(Date.now() - startRef.current));
    }, 1000);
    return () => clearInterval(tick);
  }, []);

  // GSAP initial entrance choreography
  useEffect(() => {
    gsap.registerPlugin(ScrollTrigger);
    const ctx = gsap.context(() => {
      gsap.fromTo(
        '.anim-nav',
        { y: -20, opacity: 0 },
        { y: 0, opacity: 1, duration: 0.55, ease: 'power3.out' }
      );
      gsap.fromTo(
        '.anim-stat',
        { y: 20, opacity: 0 },
        { y: 0, opacity: 1, duration: 0.5, stagger: 0.08, ease: 'power2.out', delay: 0.1 }
      );
      gsap.fromTo(
        '.anim-charts',
        { clipPath: 'inset(0 100% 0 0)', opacity: 0 },
        { clipPath: 'inset(0 0% 0 0)', opacity: 1, duration: 0.7, ease: 'power2.out', delay: 0.25 }
      );
      gsap.fromTo(
        '.anim-stream',
        { y: 24, opacity: 0 },
        { y: 0, opacity: 1, duration: 0.55, ease: 'power2.out', delay: 0.35 }
      );
      gsap.fromTo(
        '.suspicious-grid-section',
        { y: 28, opacity: 0 },
        {
          y: 0,
          opacity: 1,
          duration: 0.6,
          ease: 'power2.out',
          scrollTrigger: {
            trigger: '.suspicious-grid-section',
            start: 'top 88%',
            once: true,
          },
        }
      );
    }, rootRef);

    return () => ctx.revert();
  }, []);

  const handleView = async (alertId) => {
    try {
      const res = await fetch('/api/e4/alerts', {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ alertId, action: 'view' }),
      });
      const data = await res.json();
      if (data?.success && data.alert) {
        setAlerts(prev => prev.map(a => (a.alert_id === alertId ? data.alert : a)));
      }
    } catch {
      // ignore
    }
  };

  const handleClose = async (alertId) => {
    try {
      const res = await fetch('/api/e4/alerts', {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ alertId, action: 'close' }),
      });
      const data = await res.json();
      if (data?.success) {
        setAlerts(prev => prev.filter(a => a.alert_id !== alertId));
      }
    } catch {
      // ignore
    }
  };

  const counts = status?.counts || {};
  const queueSize = status?.engines?.e2?.queueSize || 0;
  const liveCount = status?.engines?.e1?.stats?.cleanEventsSent || 0;

  return (
    <div ref={rootRef}>
      <Head>
        <title>Network Security Monitor — Team 6</title>
        <meta name="description" content="Wireless Network Traffic Monitoring & Rule-Based Alerting System" />
      </Head>

      <div className="anim-nav">
        <Navbar engineStats={status?.engines} uptime={uptime} liveCount={liveCount} />
      </div>

      <main className="page-wrapper">
        <section className="anim-stat" style={{ marginBottom: 20 }}>
          <StatCards counts={counts} queueSize={queueSize} />
        </section>

        <section className="grid-2 anim-charts" style={{ marginBottom: 20 }}>
          <TrafficChart data={chartData} />
          <ThreatRadial alerts={alerts} />
        </section>

        <section className="anim-stream" style={{ marginBottom: 20 }}>
          <AlertStream alerts={alerts} onView={handleView} onClose={handleClose} />
        </section>

        <section className="grid-2" style={{ marginBottom: 20 }}>
          <E2SummaryTable summaries={summaries} />
          <FileDropAnalyzer />
        </section>

        <RawLogTable logs={logs} />

        <SuspiciousGrid />
      </main>
    </div>
  );
}
