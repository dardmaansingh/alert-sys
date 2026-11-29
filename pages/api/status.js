import { getPipeline } from '../../lib/pipeline';

export default async function handler(req, res) {
  if (req.method === 'GET') {
    const pipeline = getPipeline();
    const state = pipeline.getSystemState();
    return res.status(200).json({
      success: true,
      timestamp: new Date().toISOString(),
      engines: {
        e1: { name: 'E1: Capture & Clean', stats: state.e1Stats },
        e2: { name: 'E2: Worker Model (Concurrency)', stats: state.e2Stats, queueSize: state.queueSize, trackedIps: state.activeTrackedIps },
        e3: { name: 'E3: Rule-Based Detection', stats: state.e3Stats },
        e4: { name: 'E4: Storage & Management', stats: state.e4Stats }
      },
      counts: {
        totalLogs: state.e4Stats.totalLogs,
        totalSummaries: state.e4Stats.totalSummaries,
        totalAlerts: state.e4Stats.totalAlerts,
        activeAlerts: state.e4Stats.activeAlerts,
        criticalAlerts: state.e4Stats.criticalAlerts,
        highAlerts: state.e4Stats.highAlerts
      }
    });
  }

  return res.status(405).json({ error: 'Method not allowed' });
}
