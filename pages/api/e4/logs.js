import { getPipeline } from '../../../lib/pipeline';

export default async function handler(req, res) {
  if (req.method !== 'GET') {
    return res.status(405).json({ error: 'Method not allowed. Use GET.' });
  }

  const pipeline = getPipeline();
  const query = req.query || {};

  try {
    const logs = pipeline.e4.getLogs(query);
    return res.status(200).json({
      success: true,
      totalMatching: logs.length,
      logs
    });
  } catch (err) {
    return res.status(500).json({
      success: false,
      error: err.message
    });
  }
}
