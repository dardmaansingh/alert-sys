import { getPipeline } from '../../lib/pipeline';

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed. Use POST.' });
  }

  const pipeline = getPipeline();
  pipeline.reset();

  return res.status(200).json({
    success: true,
    message: 'System pipeline state, logs, summaries, and alerts have been reset to zero.'
  });
}
