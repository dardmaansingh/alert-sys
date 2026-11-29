import { getPipeline } from '../../../lib/pipeline';

export default async function handler(req, res) {
  const pipeline = getPipeline();

  if (req.method === 'GET') {
    const query = req.query || {};
    try {
      const alerts = pipeline.e4.getAlerts(query);
      return res.status(200).json({
        success: true,
        count: alerts.length,
        alerts
      });
    } catch (err) {
      return res.status(500).json({ success: false, error: err.message });
    }
  }

  if (req.method === 'PATCH') {
    const { alertId, action, userId = 1 } = req.body || {};
    if (!alertId || !action) {
      return res.status(400).json({ error: 'Provide "alertId" and "action" (view or close)' });
    }

    try {
      let updated;
      if (action === 'view') {
        updated = pipeline.e4.markAlertViewed(alertId, userId);
      } else if (action === 'close') {
        updated = pipeline.e4.closeAlert(alertId, userId);
      } else {
        return res.status(400).json({ error: 'Invalid action. Allowed: "view", "close"' });
      }

      return res.status(200).json({
        success: true,
        message: `Alert ${alertId} transitioned to ${updated.status}`,
        alert: updated
      });
    } catch (err) {
      return res.status(400).json({ success: false, error: err.message });
    }
  }

  return res.status(405).json({ error: 'Method not allowed. Use GET or PATCH.' });
}
