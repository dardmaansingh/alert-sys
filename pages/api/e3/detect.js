import { getPipeline } from '../../../lib/pipeline';

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed. Use POST.' });
  }

  const pipeline = getPipeline();
  const { summaries, log } = req.body || {};

  try {
    let alerts = [];
    if (summaries && Array.isArray(summaries)) {
      alerts = await pipeline.e3.evaluateSummaries(summaries);
    } else if (log) {
      alerts = await pipeline.e3.evaluateLog(log);
    } else {
      return res.status(400).json({ error: 'Provide "summaries" array or "log" object' });
    }

    return res.status(200).json({
      success: true,
      alertsCount: alerts.length,
      alerts
    });
  } catch (err) {
    return res.status(500).json({
      success: false,
      error: err.message
    });
  }
}
