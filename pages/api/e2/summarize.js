import { getPipeline } from '../../../lib/pipeline';

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed. Use POST.' });
  }

  const pipeline = getPipeline();

  try {
    const summaries = await pipeline.flushWindow();
    return res.status(200).json({
      success: true,
      message: 'Time window closed; summaries produced and dispatched to E3 & E4',
      summariesCount: summaries.length,
      summaries
    });
  } catch (err) {
    return res.status(500).json({
      success: false,
      error: err.message
    });
  }
}
