// POST /api/analyze-file
// Accepts raw file content (CSV/log/txt), runs it through a FRESH ISOLATED pipeline
// (does NOT pollute the global live pipeline), returns full threat analysis.

import { NetworkMonitoringPipeline } from '../../lib/pipeline';

export const config = {
  api: { bodyParser: { sizeLimit: '10mb' } }
};

function parseLineToPacket(line) {
  line = line.trim();
  if (!line || line.startsWith('#') || line.toLowerCase().startsWith('timestamp')) return null;

  const cols = line.split(',').map(c => c.trim());

  // Format: timestamp, src_ip, dst_ip, src_port, dst_port, protocol, bytes, state
  if (cols.length >= 6) {
    const srcPort = parseInt(cols[3], 10);
    const dstPort = parseInt(cols[4], 10);
    return {
      eventTime: cols[0] || new Date().toISOString(),
      sourceIp: cols[1] || '0.0.0.0',
      destinationIp: cols[2] || '0.0.0.0',
      sourcePort: isNaN(srcPort) ? 0 : srcPort,
      destinationPort: isNaN(dstPort) ? 0 : dstPort,
      protocol: cols[5]?.toUpperCase() || 'TCP',
      packetSize: parseInt(cols[6], 10) || 64,
      connection_state: cols[7] || 'ESTABLISHED'
    };
  }

  // Try space / tab separated fallback
  const parts = line.split(/\s+/);
  if (parts.length >= 5) {
    return {
      eventTime: new Date().toISOString(),
      sourceIp: parts[0] || '0.0.0.0',
      destinationIp: parts[1] || '0.0.0.0',
      sourcePort: parseInt(parts[2], 10) || 0,
      destinationPort: parseInt(parts[3], 10) || 0,
      protocol: (parts[4] || 'TCP').toUpperCase(),
      packetSize: parseInt(parts[5], 10) || 64,
      connection_state: parts[6] || 'ESTABLISHED'
    };
  }

  return null;
}

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed. Use POST.' });
  }

  const { filename = 'unknown.csv', content } = req.body || {};

  if (!content || typeof content !== 'string') {
    return res.status(400).json({ error: 'Missing "content" string in request body' });
  }

  const lines = content.split('\n');
  let totalRows = lines.length;
  let parsedSuccessfully = 0;
  let parseErrors = 0;

  // Fresh isolated pipeline — does NOT touch global live data
  const isolated = new NetworkMonitoringPipeline({
    windowSeconds: 999999, // Don't auto-flush on timer during analysis
    windowLabel: `File: ${filename}`,
    numWorkers: 4
  });

  const ingestResults = { clean: 0, bpfDropped: 0, duplicate: 0, invalid: 0 };

  for (const line of lines) {
    const packet = parseLineToPacket(line);
    if (!packet) { parseErrors++; continue; }

    parsedSuccessfully++;
    const result = await isolated.ingestPacket(packet);
    if (result.status === 'FORWARDED') ingestResults.clean++;
    else if (result.reason === 'BPF_FILTER_REJECTED') ingestResults.bpfDropped++;
    else if (result.reason === 'DUPLICATE_PACKET') ingestResults.duplicate++;
    else ingestResults.invalid++;
  }

  // Let workers drain
  await new Promise(r => setTimeout(r, 300));

  // Flush window to produce summaries and trigger E3 evaluation
  const summaries = await isolated.flushWindow();

  // Give E3 -> E4 async callbacks time to settle
  await new Promise(r => setTimeout(r, 100));

  const state = isolated.getSystemState();
  const alerts = state.recentAlerts || [];

  const criticalCount = alerts.filter(a => a.severity === 'CRITICAL').length;
  const highCount     = alerts.filter(a => a.severity === 'HIGH').length;
  const mediumCount   = alerts.filter(a => a.severity === 'MEDIUM').length;

  // Threat score: weighted sum capped at 100
  const threatScore = Math.min(100, criticalCount * 25 + highCount * 10 + mediumCount * 5);
  const threatLevel = threatScore >= 75 ? 'CRITICAL'
                    : threatScore >= 40 ? 'HIGH'
                    : threatScore >= 15 ? 'MEDIUM'
                    : 'CLEAN';

  // Stop isolated pipeline timer (cleanup)
  isolated.e2.stop();

  return res.status(200).json({
    success: true,
    filename,
    stats: {
      totalRows,
      parsedSuccessfully,
      parseErrors,
      cleanEventsSent: ingestResults.clean,
      droppedByBpf:    ingestResults.bpfDropped,
      duplicatesDropped: ingestResults.duplicate,
      invalidRecords:   ingestResults.invalid,
      logsInDb: state.e4Stats.totalLogs,
      summaryCount: state.e4Stats.totalSummaries,
    },
    summaries,
    alerts,
    threatScore,
    threatLevel
  });
}
