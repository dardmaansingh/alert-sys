import { getPipeline } from '../../../lib/pipeline';

export default async function handler(req, res) {
  if (req.method !== 'GET') {
    return res.status(405).json({ error: 'Method not allowed. Use GET.' });
  }

  const pipeline = getPipeline();
  const query = req.query || {};

  try {
    const summaries = pipeline.e4.getSummaries(query);
    return res.status(200).json({
      success: true,
      count: summaries.length,
      summaries
    });
  } catch (err) {
    return res.status(500).json({
      success: false,
      error: err.message
    });
  }
}
