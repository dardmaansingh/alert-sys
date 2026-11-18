// E3: Rule-Based Analysis & Alerting Engine (DSA / DAA)
// Evaluates thresholds, sliding windows, distinct-port scans, and alert cool-downs

const { SlidingWindowManager } = require('./sliding_window');

class RuleEngine {
  constructor(rules = []) {
    this.windowManager = new SlidingWindowManager();
    this.lastAlertTime = new Map(); // key: `${ruleId}:${sourceIp}` -> timestamp
    this.rules = rules.length > 0 ? rules : [
      {
        ruleId: 'R1',
        ruleName: 'High Traffic Burst Detection',
        ruleType: 'HIGH_TRAFFIC',
        thresholdValue: 100,
        windowSeconds: 60,
        severity: 'HIGH',
        isActive: true,
        cooldownSeconds: 120
      },
      {
        ruleId: 'R2',
        ruleName: 'High DNS Activity Anomaly',
        ruleType: 'HIGH_DNS_ACTIVITY',
        thresholdValue: 50,
        windowSeconds: 60,
        severity: 'MEDIUM',
        isActive: true,
        cooldownSeconds: 120
      },
      {
        ruleId: 'R3',
        ruleName: 'Rapid Port Scan Detection',
        ruleType: 'PORT_SCAN',
        thresholdValue: 10,
        windowSeconds: 30,
        severity: 'CRITICAL',
        isActive: true,
        cooldownSeconds: 300
      }
    ];
  }

  setRules(rules) {
    this.rules = rules;
  }

  processLog(log) {
    const alerts = [];
    const ip = log.sourceIp;
    const destPort = Number(log.destinationPort || 0);
    const eventTime = log.eventTime ? new Date(log.eventTime).getTime() : Date.now();

    // 1. Record event into sliding windows
    this.windowManager.recordEvent(ip, eventTime, destPort);

    // 2. Evaluate active rules
    for (const rule of this.rules) {
      if (!rule.isActive) continue;

      // Evict timestamps older than this rule's sliding window
      this.windowManager.evictExpired(ip, eventTime, rule.windowSeconds);

      let triggered = false;
      let observedValue = 0;
      let reason = '';

      if (rule.ruleType === 'HIGH_TRAFFIC') {
        observedValue = this.windowManager.getTrafficCount(ip);
        if (observedValue > rule.thresholdValue) {
          triggered = true;
          reason = `Traffic burst: ${observedValue} events in last ${rule.windowSeconds}s (threshold: ${rule.thresholdValue})`;
        }
      } else if (rule.ruleType === 'HIGH_DNS_ACTIVITY') {
        observedValue = this.windowManager.getDnsCount(ip);
        if (observedValue > rule.thresholdValue) {
          triggered = true;
          reason = `DNS query burst: ${observedValue} queries to port 53 in last ${rule.windowSeconds}s (threshold: ${rule.thresholdValue})`;
        }
      } else if (rule.ruleType === 'PORT_SCAN') {
        observedValue = this.windowManager.getDistinctPortCount(ip);
        if (observedValue > rule.thresholdValue) {
          triggered = true;
          reason = `Port scan detected: ${observedValue} distinct destination ports targeted in last ${rule.windowSeconds}s (threshold: ${rule.thresholdValue})`;
        }
      }

      if (triggered) {
        const alert = this._raiseAlert(rule, ip, eventTime, reason, log);
        if (alert) {
          alerts.push(alert);
        }
      }
    }

    return alerts;
  }

  _raiseAlert(rule, sourceIp, eventTime, reason, triggeringLog) {
    const alertKey = `${rule.ruleId}:${sourceIp}`;
    const lastTime = this.lastAlertTime.get(alertKey) || 0;
    const cooldownMs = (rule.cooldownSeconds || 60) * 1000;

    // Alert Cool-down Check
    if (eventTime - lastTime < cooldownMs) {
      // Cooldown active, suppress duplicate alert
      return null;
    }

    // Record alert timestamp for cooldown
    this.lastAlertTime.set(alertKey, eventTime);

    return {
      rule_id: rule.ruleId,
      log_id: triggeringLog ? (triggeringLog._id || triggeringLog.logId || null) : null,
      alert_time: new Date(eventTime),
      alert_type: rule.ruleType,
      severity: rule.severity,
      source_ip: sourceIp,
      description: `${rule.ruleName} - ${reason}`,
      status: 'GENERATED',
      created_at: new Date()
    };
  }
}

module.exports = { RuleEngine };
