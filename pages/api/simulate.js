import fs from 'fs';
import path from 'path';
import { getPipeline } from '../../lib/pipeline';
import { SUSPICIOUS_ACTIVITIES } from '../../engines/e3_detection';

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed. Use POST.' });
  }

  const pipeline = getPipeline();
  const { type = 'port_scan', activityId } = req.body || {};

  try {
    let result = { type, injectedCount: 0, description: '' };

    if (type === 'port_scan') {
      // Simulates attacker probing 20 distinct ports
      const attackerIp = '10.12.4.99';
      for (let p = 1; p <= 20; p++) {
        await pipeline.ingestPacket({
          sourceIp: attackerIp,
          destinationIp: '198.51.100.50',
          sourcePort: 50000 + p,
          destinationPort: p === 20 ? 8080 : p * 10,
          protocol: 'TCP',
          packetSize: 64,
          connection_state: 'NEW'
        });
      }
      result.injectedCount = 20;
      result.description = `Injected 20 probe packets across 20 distinct ports from ${attackerIp}`;

      // Short wait for workers then flush window
      await new Promise(r => setTimeout(r, 150));
      const summaries = await pipeline.flushWindow();
      result.summariesGenerated = summaries.length;
    }

    else if (type === 'dos_flood') {
      // Simulates DoS flood of 120 rapid packets
      const flooderIp = '10.33.1.205';
      for (let i = 1; i <= 120; i++) {
        await pipeline.ingestPacket({
          sourceIp: flooderIp,
          destinationIp: '198.51.100.1',
          sourcePort: 45000 + (i % 500),
          destinationPort: 443,
          protocol: 'TCP',
          packetSize: 512,
          connection_state: 'ESTABLISHED'
        });
      }
      result.injectedCount = 120;
      result.description = `Injected 120 high-rate packets from ${flooderIp} targeting port 443`;

      await new Promise(r => setTimeout(r, 200));
      const summaries = await pipeline.flushWindow();
      result.summariesGenerated = summaries.length;
    }

    else if (type === 'failed_probe') {
      // Simulates failed connections / authentication brute force
      const bruteIp = '10.44.8.12';
      for (let i = 1; i <= 15; i++) {
        await pipeline.ingestPacket({
          sourceIp: bruteIp,
          destinationIp: '198.51.100.22',
          sourcePort: 38000 + i,
          destinationPort: 22,
          protocol: 'TCP',
          packetSize: 128,
          connection_state: 'FAILED',
          failed: true
        });
      }
      result.injectedCount = 15;
      result.description = `Injected 15 failed authentication attempts from ${bruteIp} to SSH port 22`;

      await new Promise(r => setTimeout(r, 150));
      const summaries = await pipeline.flushWindow();
      result.summariesGenerated = summaries.length;
    }

    else if (type === 'normal_traffic') {
      // Benign everyday campus traffic
      const normalIps = ['10.1.2.15', '10.1.2.24', '10.1.5.88'];
      for (let i = 0; i < 15; i++) {
        const ip = normalIps[i % normalIps.length];
        await pipeline.ingestPacket({
          sourceIp: ip,
          destinationIp: '8.8.8.8',
          sourcePort: 52000 + i,
          destinationPort: (i % 2 === 0) ? 443 : 53,
          protocol: (i % 2 === 0) ? 'TCP' : 'UDP',
          packetSize: 120 + (i * 15),
          connection_state: 'ESTABLISHED'
        });
      }
      result.injectedCount = 15;
      result.description = 'Injected 15 benign campus browsing and DNS lookup packets';
    }

    else if (type === 'campus_dataset') {
      // Ingest from logs CSV
      const csvPath = path.join(process.cwd(), 'logs', 'port_scan_simulation_logs.csv');
      if (fs.existsSync(csvPath)) {
        const lines = fs.readFileSync(csvPath, 'utf8').split('\n').filter(Boolean);
        // Take header line off
        const dataLines = lines.slice(1, 51); // ingest 50 records
        for (const line of dataLines) {
          const cols = line.split(',');
          if (cols.length >= 6) {
            await pipeline.ingestPacket({
              sourceIp: cols[1]?.trim(),
              destinationIp: cols[2]?.trim(),
              sourcePort: Number(cols[3]?.trim()) || 0,
              destinationPort: Number(cols[4]?.trim()) || 0,
              protocol: cols[5]?.trim() || 'TCP',
              packetSize: Number(cols[6]?.trim()) || 64,
              eventTime: cols[0]?.trim(),
              connection_state: 'NEW'
            });
          }
        }
        result.injectedCount = dataLines.length;
        result.description = `Ingested ${dataLines.length} events from campus demonstration CSV dataset`;

        await new Promise(r => setTimeout(r, 200));
        await pipeline.flushWindow();
      }
    }

    else if (type === 'suspicious_activity') {
      const act = SUSPICIOUS_ACTIVITIES.find(a => a.id === activityId) || SUSPICIOUS_ACTIVITIES[0];
      for (const p of act.packets) {
        await pipeline.ingestPacket({
          sourceIp: p.sourceIp,
          destinationIp: p.destinationIp || '198.51.100.1',
          sourcePort: p.sourcePort || 51234,
          destinationPort: p.destinationPort || 80,
          protocol: p.protocol || 'TCP',
          packetSize: p.packetSize || 64,
          message: p.message || act.name,
          connection_state: p.status === 'FAILED' ? 'FAILED' : 'ESTABLISHED'
        });
        // Also stream directly to rule engine for pattern matching
        await pipeline.e3.evaluateLog(p);
      }
      result.injectedCount = act.packets.length;
      result.description = `Injected Activity ${act.id} (${act.name}): ${act.whySuspicious}`;

      await new Promise(r => setTimeout(r, 150));
      await pipeline.flushWindow();
    }

    const state = pipeline.getSystemState();

    return res.status(200).json({
      success: true,
      result,
      stats: {
        totalLogs: state.e4Stats.totalLogs,
        totalSummaries: state.e4Stats.totalSummaries,
        totalAlerts: state.e4Stats.totalAlerts
      }
    });
  } catch (err) {
    return res.status(500).json({
      success: false,
      error: err.message
    });
  }
}
