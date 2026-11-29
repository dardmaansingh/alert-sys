import { getPipeline } from '../../../lib/pipeline';

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed. Use POST.' });
  }

  const pipeline = getPipeline();
  const rawPacket = req.body;

  if (!rawPacket) {
    return res.status(400).json({ error: 'Missing packet payload in request body' });
  }

  try {
    const result = await pipeline.ingestPacket(rawPacket);
    return res.status(200).json({
      success: true,
      result
    });
  } catch (err) {
    return res.status(500).json({
      success: false,
      error: err.message
    });
  }
}
