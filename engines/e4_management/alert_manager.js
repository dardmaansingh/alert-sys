// E4: Alert Manager & Lifecycle State Machine (Sprint 1 §4.16 & §4.18)
// Lifecycle: GENERATED -> STORED -> VIEWED -> CLOSED

class AlertManager {
  constructor() {
    this.alerts = [];
    this.alertIndex = new Map(); // alertId -> alert
    this.severityIndex = new Map(); // severity -> Array<alertId>
    this.statusIndex = new Map(); // status -> Array<alertId>
    this.nextAlertId = 1;
  }

  storeAlert(alertData) {
    const id = this.nextAlertId++;
    const record = {
      alert_id: id,
      rule_id: alertData.rule_id,
      log_id: alertData.log_id || null,
      viewed_by: alertData.viewed_by || null,
      alert_time: alertData.alert_time ? new Date(alertData.alert_time) : new Date(),
      alert_type: alertData.alert_type,
      severity: alertData.severity,
      source_ip: alertData.source_ip,
      description: alertData.description,
      status: 'STORED', // Moves from GENERATED to STORED upon persistence
      created_at: new Date(),
      updated_at: new Date()
    };

    this.alerts.push(record);
    this.alertIndex.set(id, record);

    // Update severity index
    if (!this.severityIndex.has(record.severity)) {
      this.severityIndex.set(record.severity, []);
    }
    this.severityIndex.get(record.severity).push(id);

    // Update status index
    if (!this.statusIndex.has(record.status)) {
      this.statusIndex.set(record.status, []);
    }
    this.statusIndex.get(record.status).push(id);

    return record;
  }

  // State machine transition: STORED -> VIEWED
  markAsViewed(alertId, userId) {
    const alert = this.alertIndex.get(alertId);
    if (!alert) {
      throw new Error(`ALERT_NOT_FOUND: Alert with ID ${alertId} does not exist`);
    }

    if (alert.status === 'CLOSED') {
      throw new Error(`INVALID_STATE_TRANSITION: Cannot view already CLOSED alert`);
    }

    alert.status = 'VIEWED';
    alert.viewed_by = userId;
    alert.updated_at = new Date();
    return alert;
  }

  // State machine transition: VIEWED / STORED -> CLOSED
  closeAlert(alertId, userId) {
    const alert = this.alertIndex.get(alertId);
    if (!alert) {
      throw new Error(`ALERT_NOT_FOUND: Alert with ID ${alertId} does not exist`);
    }

    if (alert.status === 'CLOSED') {
      throw new Error(`INVALID_STATE_TRANSITION: Alert is already CLOSED`);
    }

    alert.status = 'CLOSED';
    alert.closed_by = userId;
    alert.updated_at = new Date();
    return alert;
  }

  filterAlerts(criteria = {}) {
    return this.alerts.filter(a => {
      if (criteria.severity && a.severity !== criteria.severity) return false;
      if (criteria.status && a.status !== criteria.status) return false;
      if (criteria.source_ip && a.source_ip !== criteria.source_ip) return false;
      if (criteria.rule_id && a.rule_id !== criteria.rule_id) return false;
      return true;
    });
  }

  getAll() {
    return [...this.alerts];
  }
}

module.exports = { AlertManager };
