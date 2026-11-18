// E4: Report Generator (Sprint 1 §4.15 & §4.19)
// Generates summary reports and audit exports from stored logs and alerts

class ReportGenerator {
  static generateSummary(logStorage, alertManager, periodStart, periodEnd) {
    const start = new Date(periodStart);
    const end = new Date(periodEnd);

    const logs = logStorage.search({ startTime: start, endTime: end });
    const alerts = alertManager.getAll().filter(a => a.alert_time >= start && a.alert_time <= end);

    const alertsBySeverity = {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0
    };

    const alertsByType = {};
    const topSuspiciousIps = {};

    for (const a of alerts) {
      alertsBySeverity[a.severity] = (alertsBySeverity[a.severity] || 0) + 1;
      alertsByType[a.alert_type] = (alertsByType[a.alert_type] || 0) + 1;
      topSuspiciousIps[a.source_ip] = (topSuspiciousIps[a.source_ip] || 0) + 1;
    }

    return {
      reportType: 'SECURITY_INCIDENT_SUMMARY',
      periodStart: start,
      periodEnd: end,
      generatedAt: new Date(),
      totalLogsProcessed: logs.length,
      totalAlertsRaised: alerts.length,
      alertsBySeverity,
      alertsByType,
      topSuspiciousIps,
      statusBreakdown: {
        STORED: alerts.filter(a => a.status === 'STORED').length,
        VIEWED: alerts.filter(a => a.status === 'VIEWED').length,
        CLOSED: alerts.filter(a => a.status === 'CLOSED').length
      }
    };
  }
}

module.exports = { ReportGenerator };
