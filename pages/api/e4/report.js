import { getPipeline } from '../../../lib/pipeline';

export default async function handler(req, res) {
  if (req.method !== 'GET') {
    return res.status(405).json({ error: 'Method not allowed. Use GET.' });
  }

  const pipeline = getPipeline();

  try {
    const report = pipeline.e4.generateReport();
    return res.status(200).json({
      success: true,
      report
    });
  } catch (err) {
    return res.status(500).json({
      success: false,
      error: err.message
    });
  }
}
