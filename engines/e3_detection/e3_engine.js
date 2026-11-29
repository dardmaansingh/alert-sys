// E3: Rule-Based Detection Engine (Decides what is suspicious)
// 1. Compares each E2 window summary with its rules:
//    - More than 15 distinct ports -> PORT_SCAN (CRITICAL)
//    - High connection count (> 100) -> HIGH_TRAFFIC / DOS_FLOOD (HIGH)
//    - High failed connection count (> 10) -> BRUTE_FORCE / FAILED_PROBE (HIGH)
//    - High byte transfer volume (> 5MB) -> DATA_EXFILTRATION / BANDWIDTH_ABUSE (MEDIUM)
// 2. Evaluates individual stream events and the 20 explainable suspicious activity rules.
// 3. Creates an alert with rule type, severity, and details, and gives it to E4.

const { RuleEngine } = require('./rule_engine');
const { SUSPICIOUS_ACTIVITIES } = require('./suspicious_activities');

class E3Engine {
  constructor(options = {}) {
    this.ruleEngine = new RuleEngine(options.rules || []);
    this.onAlert = options.onAlert || null; // E3 -> E4 callback
    this.alerts = [];
    this.alertCounter = 1;

    // Default threshold rules for window summaries
    this.summaryRules = [
      {
        ruleId: 'SR-01',
        name: 'Rapid Port Scan Detection',
        type: 'PORT_SCAN',
        check: (s) => s.distinct_ports > 15,
        severity: 'CRITICAL',
        getDescription: (s) => `Rapid Port Scan Detected: ${s.distinct_ports} distinct ports scanned by ${s.source_ip} (threshold: 15) in ${s.window}`,
        observed: (s) => s.distinct_ports,
        threshold: 15
      },
      {
        ruleId: 'SR-02',
        name: 'High Connection Rate / DoS Flood',
        type: 'HIGH_TRAFFIC',
        check: (s) => s.connections > 100,
        severity: 'HIGH',
        getDescription: (s) => `Connection Flood Anomaly: ${s.connections} connections from ${s.source_ip} (threshold: 100) in ${s.window}`,
        observed: (s) => s.connections,
        threshold: 100
      },
      {
        ruleId: 'SR-03',
        name: 'Failed Connection Spike / Probing',
        type: 'FAILED_CONNECTIONS_PROBE',
        check: (s) => s.failed_connections >= 10,
        severity: 'HIGH',
        getDescription: (s) => `Authentication/Connection Failure Spike: ${s.failed_connections} failed connections from ${s.source_ip} (threshold: 10) in ${s.window}`,
        observed: (s) => s.failed_connections,
        threshold: 10
      },
      {
        ruleId: 'SR-04',
        name: 'High Bandwidth Exfiltration',
        type: 'BANDWIDTH_ABUSE',
        check: (s) => s.bytes > 5 * 1024 * 1024, // 5MB
        severity: 'MEDIUM',
        getDescription: (s) => `Abnormal Data Transfer: ${(s.bytes / (1024 * 1024)).toFixed(2)} MB transferred by ${s.source_ip} in ${s.window}`,
        observed: (s) => s.bytes,
        threshold: 5 * 1024 * 1024
      }
    ];

    this.stats = {
      summariesEvaluated: 0,
      logsEvaluated: 0,
      alertsGenerated: 0
    };
  }

  // Evaluate batch of E2 window summaries
  async evaluateSummaries(summaries) {
    const generatedAlerts = [];

    for (const summary of summaries) {
      this.stats.summariesEvaluated++;

      for (const rule of this.summaryRules) {
        if (rule.check(summary)) {
          const alert = {
            alert_id: `ALT-${Date.now()}-${this.alertCounter++}`,
            rule_id: rule.ruleId,
            rule_name: rule.name,
            rule_type: rule.type,
            severity: rule.severity,
            source_ip: summary.source_ip,
            description: rule.getDescription(summary),
            observed_value: rule.observed(summary),
            threshold_value: rule.threshold,
            window: summary.window,
            timestamp: new Date().toISOString(),
            status: 'STORED',
            summaryContext: {
              connections: summary.connections,
              distinct_ports: summary.distinct_ports,
              bytes: summary.bytes,
              failed_connections: summary.failed_connections
            }
          };

          this.alerts.push(alert);
          this.stats.alertsGenerated++;
          generatedAlerts.push(alert);

          // Handoff to E4
          if (this.onAlert) {
            try {
              await this.onAlert(alert);
            } catch (err) {
              console.error('Error forwarding alert to E4:', err.message);
            }
          }
        }
      }
    }

    return generatedAlerts;
  }

  // Evaluate individual log against sliding window rules & 20 suspicious activities
  async evaluateLog(log) {
    this.stats.logsEvaluated++;
    const raised = this.ruleEngine.processLog(log);
    const results = [];

    for (const a of raised) {
      const alert = {
        alert_id: `ALT-${Date.now()}-${this.alertCounter++}`,
        rule_id: a.rule_id || 'R-STREAM',
        rule_name: a.rule_type,
        rule_type: a.rule_type,
        severity: a.severity || 'MEDIUM',
        source_ip: a.source_ip || log.sourceIp || log.src_ip,
        description: a.description,
        observed_value: a.observed_value || 1,
        threshold_value: a.threshold_value || 1,
        timestamp: new Date().toISOString(),
        status: 'STORED'
      };

      this.alerts.push(alert);
      this.stats.alertsGenerated++;
      results.push(alert);

      if (this.onAlert) {
        try {
          await this.onAlert(alert);
        } catch (err) {
          console.error('Error forwarding stream alert to E4:', err.message);
        }
      }
    }

    return results;
  }

  getAlerts() {
    return [...this.alerts];
  }

  getStats() {
    return { ...this.stats, totalAlerts: this.alerts.length };
  }

  reset() {
    this.alerts = [];
    this.ruleEngine = new RuleEngine();
    this.stats = {
      summariesEvaluated: 0,
      logsEvaluated: 0,
      alertsGenerated: 0
    };
  }
}

module.exports = {
  E3Engine
};
