// E4: Storage & Management Engine (Stores and Shows)
// 1. Saves raw structured logs, E2 window summaries, and E3 security alerts in database/indexed storage.
// 2. Supports full querying, filtering (by IP, protocol, severity, status), and alert lifecycle state management.
// 3. Feeds clean data to the web dashboard and report generator.

const { LogStorage } = require('./log_storage');
const { AlertManager } = require('./alert_manager');
const { AuthSecurity } = require('./auth_security');
const { ReportGenerator } = require('./report_generator');

class E4Engine {
  constructor() {
    this.logStorage = new LogStorage();
    this.alertManager = new AlertManager();
    this.summaries = []; // list of window summaries stored
    this.auth = new AuthSecurity();
    this.reportGen = new ReportGenerator(this.logStorage, this.alertManager);

    this.stats = {
      totalLogsSaved: 0,
      totalSummariesSaved: 0,
      totalAlertsSaved: 0
    };
  }

  // Save raw structured log from E2/E1
  saveLog(logRecord) {
    this.stats.totalLogsSaved++;
    return this.logStorage.insert({
      eventTime: logRecord.time || logRecord.eventTime || new Date(),
      sourceIp: logRecord.src_ip || logRecord.sourceIp,
      destinationIp: logRecord.dst_ip || logRecord.destinationIp,
      sourcePort: logRecord.src_port || logRecord.sourcePort,
      destinationPort: logRecord.dst_port || logRecord.destinationPort,
      protocol: logRecord.protocol || 'TCP',
      packetSize: logRecord.bytes || logRecord.packetSize || 64,
      connection_state: logRecord.connection_state || 'ESTABLISHED',
      message: logRecord.description || logRecord.message || ''
    });
  }

  // Save window summary from E2
  saveSummary(summary) {
    this.stats.totalSummariesSaved++;
    const record = {
      summary_id: `SUM-${Date.now()}-${this.summaries.length + 1}`,
      source_ip: summary.source_ip,
      distinct_ports: summary.distinct_ports,
      distinct_ports_list: summary.distinct_ports_list || [],
      connections: summary.connections,
      bytes: summary.bytes,
      failed_connections: summary.failed_connections,
      window: summary.window || '5 min window',
      window_seconds: summary.window_seconds || 300,
      window_start: summary.window_start || new Date().toISOString(),
      window_end: summary.window_end || new Date().toISOString(),
      formatted: summary.formatted || `${summary.source_ip}: ${summary.distinct_ports} distinct ports, ${summary.connections} connections, ${summary.failed_connections} failed`,
      stored_at: new Date().toISOString()
    };
    this.summaries.unshift(record); // newest first
    if (this.summaries.length > 500) {
      this.summaries.pop();
    }
    return record;
  }

  // Save alert from E3
  saveAlert(alert) {
    this.stats.totalAlertsSaved++;
    return this.alertManager.storeAlert({
      rule_id: alert.rule_id,
      alert_type: alert.rule_type || alert.alert_type,
      severity: alert.severity || 'MEDIUM',
      source_ip: alert.source_ip,
      description: alert.description,
      alert_time: alert.timestamp || new Date()
    });
  }

  // Query logs with filters
  getLogs(query = {}) {
    let results = [...this.logStorage.logs];

    if (query.source_ip) {
      results = results.filter(l => l.source_ip.includes(query.source_ip));
    }
    if (query.destination_port) {
      const port = Number(query.destination_port);
      results = results.filter(l => l.destination_port === port);
    }
    if (query.protocol) {
      const proto = query.protocol.toUpperCase();
      results = results.filter(l => l.protocol.toUpperCase() === proto);
    }
    if (query.search) {
      const s = query.search.toLowerCase();
      results = results.filter(l => 
        l.source_ip.toLowerCase().includes(s) ||
        l.destination_ip.toLowerCase().includes(s) ||
        String(l.destination_port).includes(s) ||
        (l.message && l.message.toLowerCase().includes(s))
      );
    }

    const limit = Number(query.limit) || 100;
    return results.slice(-limit).reverse(); // latest first
  }

  // Query summaries
  getSummaries(query = {}) {
    let results = [...this.summaries];
    if (query.source_ip) {
      results = results.filter(s => s.source_ip.includes(query.source_ip));
    }
    const limit = Number(query.limit) || 100;
    return results.slice(0, limit);
  }

  // Query alerts
  getAlerts(query = {}) {
    let results = [...this.alertManager.alerts];
    if (query.severity) {
      results = results.filter(a => a.severity === query.severity);
    }
    if (query.status) {
      results = results.filter(a => a.status === query.status);
    }
    if (query.source_ip) {
      results = results.filter(a => a.source_ip.includes(query.source_ip));
    }
    const limit = Number(query.limit) || 100;
    return results.slice(-limit).reverse(); // latest first
  }

  // Alert lifecycle actions
  markAlertViewed(alertId, userId = 1) {
    return this.alertManager.markAsViewed(Number(alertId), userId);
  }

  closeAlert(alertId, userId = 1) {
    return this.alertManager.closeAlert(Number(alertId), userId);
  }

  generateReport() {
    return this.reportGen.generateSummaryReport();
  }

  getStats() {
    return {
      totalLogs: this.logStorage.logs.length,
      totalSummaries: this.summaries.length,
      totalAlerts: this.alertManager.alerts.length,
      activeAlerts: this.alertManager.alerts.filter(a => a.status !== 'CLOSED').length,
      criticalAlerts: this.alertManager.alerts.filter(a => a.severity === 'CRITICAL' && a.status !== 'CLOSED').length,
      highAlerts: this.alertManager.alerts.filter(a => a.severity === 'HIGH' && a.status !== 'CLOSED').length
    };
  }

  reset() {
    this.logStorage = new LogStorage();
    this.alertManager = new AlertManager();
    this.summaries = [];
    this.stats = {
      totalLogsSaved: 0,
      totalSummariesSaved: 0,
      totalAlertsSaved: 0
    };
  }
}

module.exports = {
  E4Engine
};
