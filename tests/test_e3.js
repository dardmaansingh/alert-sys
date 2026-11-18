// Algorithmic & Rule Tests for Engine 3 (Rule-Based Analysis & Alerting Engine)
const { RuleEngine, Deque, SlidingWindowManager } = require('../engines/e3_detection');

function runE3Tests() {
  const results = [];

  // TC-E3-01: Rule R1 - High Traffic Burst Detection
  try {
    const engine = new RuleEngine([
      {
        ruleId: 'R1',
        ruleName: 'High Traffic Burst Detection',
        ruleType: 'HIGH_TRAFFIC',
        thresholdValue: 10,
        windowSeconds: 60,
        severity: 'HIGH',
        isActive: true,
        cooldownSeconds: 60
      }
    ]);

    const ip = '10.12.4.143';
    let alertsRaised = [];

    // Send 15 packets inside window (threshold = 10)
    const baseTime = Date.now();
    for (let i = 0; i < 15; i++) {
      const alerts = engine.processLog({
        sourceIp: ip,
        eventTime: new Date(baseTime + (i * 1000)),
        destinationPort: 443
      });
      if (alerts.length > 0) {
        alertsRaised.push(...alerts);
      }
    }

    const pass = alertsRaised.length === 1 && alertsRaised[0].rule_id === 'R1' && alertsRaised[0].severity === 'HIGH';
    results.push({
      testId: 'TC-E3-01',
      description: 'Sliding window high traffic burst detection (Rule R1)',
      type: 'Normal / Threshold',
      input: '15 packets within 15 seconds from 10.12.4.143 (threshold = 10)',
      expected: 'Alert R1 generated with severity HIGH',
      actual: `Alert raised: type=${alertsRaised[0]?.alert_type}, desc="${alertsRaised[0]?.description}"`,
      pass
    });
  } catch (err) {
    results.push({ testId: 'TC-E3-01', pass: false, actual: err.message });
  }

  // TC-E3-02: Rule R2 - High DNS Activity Anomaly
  try {
    const engine = new RuleEngine([
      {
        ruleId: 'R2',
        ruleName: 'High DNS Activity Anomaly',
        ruleType: 'HIGH_DNS_ACTIVITY',
        thresholdValue: 5,
        windowSeconds: 30,
        severity: 'MEDIUM',
        isActive: true,
        cooldownSeconds: 60
      }
    ]);

    const ip = '10.3.4.47';
    let alertsRaised = [];
    const baseTime = Date.now();

    // Send 8 DNS queries (dport = 53)
    for (let i = 0; i < 8; i++) {
      const alerts = engine.processLog({
        sourceIp: ip,
        eventTime: new Date(baseTime + (i * 500)),
        destinationPort: 53,
        protocol: 'UDP'
      });
      if (alerts.length > 0) alertsRaised.push(...alerts);
    }

    const pass = alertsRaised.length === 1 && alertsRaised[0].rule_id === 'R2';
    results.push({
      testId: 'TC-E3-02',
      description: 'DNS query burst anomaly detection on port 53 (Rule R2)',
      type: 'Normal / Pattern',
      input: '8 DNS queries to port 53 in 4 seconds (threshold = 5)',
      expected: 'Alert R2 generated with severity MEDIUM',
      actual: `Alert raised: type=${alertsRaised[0]?.alert_type}, desc="${alertsRaised[0]?.description}"`,
      pass
    });
  } catch (err) {
    results.push({ testId: 'TC-E3-02', pass: false, actual: err.message });
  }

  // TC-E3-03: Rule R3 - Rapid Port Scan Detection (Distinct Ports)
  try {
    const engine = new RuleEngine([
      {
        ruleId: 'R3',
        ruleName: 'Rapid Port Scan Detection',
        ruleType: 'PORT_SCAN',
        thresholdValue: 5,
        windowSeconds: 30,
        severity: 'CRITICAL',
        isActive: true,
        cooldownSeconds: 60
      }
    ]);

    const ip = '10.3.1.194';
    const targetPorts = [21, 22, 23, 80, 443, 8080, 3306]; // 7 distinct ports
    let alertsRaised = [];
    const baseTime = Date.now();

    for (let i = 0; i < targetPorts.length; i++) {
      const alerts = engine.processLog({
        sourceIp: ip,
        eventTime: new Date(baseTime + (i * 200)),
        destinationPort: targetPorts[i],
        protocol: 'TCP'
      });
      if (alerts.length > 0) alertsRaised.push(...alerts);
    }

    const pass = alertsRaised.length === 1 && alertsRaised[0].rule_id === 'R3' && alertsRaised[0].severity === 'CRITICAL';
    results.push({
      testId: 'TC-E3-03',
      description: 'Rapid port scan detection tracking distinct destination ports (Rule R3)',
      type: 'Normal / Port-Scan',
      input: 'Attacker touching 7 distinct ports in 1.4s (threshold = 5 distinct ports)',
      expected: 'Alert R3 generated with severity CRITICAL',
      actual: `Alert raised: type=${alertsRaised[0]?.alert_type}, desc="${alertsRaised[0]?.description}"`,
      pass
    });
  } catch (err) {
    results.push({ testId: 'TC-E3-03', pass: false, actual: err.message });
  }

  // TC-E3-04: Alert Cooldown Suppression
  try {
    const engine = new RuleEngine([
      {
        ruleId: 'R1',
        ruleName: 'High Traffic Burst',
        ruleType: 'HIGH_TRAFFIC',
        thresholdValue: 5,
        windowSeconds: 60,
        severity: 'HIGH',
        isActive: true,
        cooldownSeconds: 120 // 2 minutes cooldown
      }
    ]);

    const ip = '10.99.1.1';
    let totalAlerts = 0;
    const baseTime = Date.now();

    // 20 packets continuously in first 10 seconds
    for (let i = 0; i < 20; i++) {
      const alerts = engine.processLog({
        sourceIp: ip,
        eventTime: new Date(baseTime + (i * 500)),
        destinationPort: 80
      });
      totalAlerts += alerts.length;
    }

    // Cooldown must suppress duplicate alerts after the 1st trigger
    const pass = totalAlerts === 1;
    results.push({
      testId: 'TC-E3-04',
      description: 'Alert cool-down suppression preventing duplicate alert storms',
      type: 'Security / Boundary',
      input: '20 consecutive packets during an ongoing flood within 10 seconds',
      expected: 'Only 1 alert generated; subsequent 14 triggers suppressed by cooldown',
      actual: `Total alerts produced: ${totalAlerts} (suppression verified)`,
      pass
    });
  } catch (err) {
    results.push({ testId: 'TC-E3-04', pass: false, actual: err.message });
  }

  // TC-E3-05: Sliding Window Expiration (No false alert for slow spread-out traffic)
  try {
    const manager = new SlidingWindowManager();
    const ip = '10.50.0.5';
    const now = 1000000;

    // Send 5 events spaced 30 seconds apart (window = 60s)
    manager.recordEvent(ip, now, 80);
    manager.recordEvent(ip, now + 30000, 80);
    manager.recordEvent(ip, now + 65000, 80); // first event (now) has expired at t = now + 65000
    manager.evictExpired(ip, now + 65000, 60);

    const activeCount = manager.getTrafficCount(ip);
    // At t = now + 65000, cutoff is now + 5000. So event 1 (now) is evicted, leaving 2 events.
    const pass = activeCount === 2;
    results.push({
      testId: 'TC-E3-05',
      description: 'Sliding window timestamp eviction of expired events (amortized O(1))',
      type: 'Algorithm / Eviction',
      input: '3 events at t=0s, t=30s, t=65s evaluated with 60s window',
      expected: 'First event evicted, exactly 2 active events remaining in deque',
      actual: `Active events in sliding window: ${activeCount}`,
      pass
    });
  } catch (err) {
    results.push({ testId: 'TC-E3-05', pass: false, actual: err.message });
  }

  return results;
}

module.exports = { runE3Tests };

if (require.main === module) {
  console.log(JSON.stringify(runE3Tests(), null, 2));
}
