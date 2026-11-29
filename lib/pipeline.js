// Central Network Security Pipeline Coordinator
// Connects E1 -> E2 -> E3 -> E4 cleanly

const { E1Engine } = require('../engines/e1_collection');
const { E2Engine } = require('../engines/e2_processing');
const { E3Engine } = require('../engines/e3_detection');
const { E4Engine } = require('../engines/e4_management');

class NetworkMonitoringPipeline {
  constructor(options = {}) {
    this.e4 = new E4Engine();

    // E3 forwards alerts to E4
    this.e3 = new E3Engine({
      onAlert: async (alert) => {
        return this.e4.saveAlert(alert);
      }
    });

    // E2 forwards summaries to E3 and raw structured events to E4
    this.e2 = new E2Engine({
      windowSeconds: options.windowSeconds || 5, // 5s for snappy interactive demo / simulation
      windowLabel: options.windowLabel || '5 sec window',
      numWorkers: options.numWorkers || 4,
      onSummaryBatch: async (summaries) => {
        // E2 passes summaries in batches to E3
        const alerts = await this.e3.evaluateSummaries(summaries);
        // E2 also saves summaries to E4
        for (const s of summaries) {
          this.e4.saveSummary(s);
        }
        return alerts;
      },
      onRawEvent: async (event) => {
        // E2 forwards raw structured events to E4 so database has full logs
        return this.e4.saveLog(event);
      }
    });

    // E1 captures, cleans, deduplicates, and sends syslog to E2
    this.e1 = new E1Engine();

    // Start E2 worker pool
    this.e2.start();
  }

  // Ingest raw packet into E1
  async ingestPacket(rawPacket) {
    const e1Result = this.e1.processPacket(rawPacket);
    if (e1Result.status !== 'CLEAN') {
      return {
        stage: 'E1_CAPTURE_CLEAN',
        status: e1Result.status,
        reason: e1Result.reason
      };
    }

    // E1 sends clean record as syslog message to E2 receiver
    await this.e2.receive(e1Result.cleanEvent);

    return {
      stage: 'E1_SUCCESS_FORWARDED_TO_E2',
      status: 'FORWARDED',
      cleanEvent: e1Result.cleanEvent
    };
  }

  // Force close current E2 time window and generate summaries immediately
  async flushWindow() {
    return await this.e2.flushWindow();
  }

  // Get full system state and telemetry across all engines
  getSystemState() {
    return {
      e1Stats: this.e1.getStats(),
      e2Stats: this.e2.getStats(),
      e3Stats: this.e3.getStats(),
      e4Stats: this.e4.getStats(),
      queueSize: this.e2.queue.size(),
      activeTrackedIps: this.e2.ipCounters.size,
      recentLogs: this.e4.getLogs({ limit: 50 }),
      recentSummaries: this.e4.getSummaries({ limit: 20 }),
      recentAlerts: this.e4.getAlerts({ limit: 50 })
    };
  }

  reset() {
    this.e1.reset();
    this.e2.reset();
    this.e3.reset();
    this.e4.reset();
  }
}

// Global singleton instance for Next.js API routes
let globalPipeline = null;

function getPipeline() {
  if (!globalPipeline) {
    globalPipeline = new NetworkMonitoringPipeline({
      windowSeconds: 5,
      windowLabel: '5s simulation window',
      numWorkers: 4
    });
  }
  return globalPipeline;
}

module.exports = {
  NetworkMonitoringPipeline,
  getPipeline
};
