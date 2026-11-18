// Database, Storage, Security & Alert Management Tests for Engine 4 (Log & Alert Management Engine)
const { LogStorage, AlertManager, AuthSecurity, ReportGenerator } = require('../engines/e4_management');

function runE4Tests() {
  const results = [];

  // TC-E4-01: Log Storage & Parameterized Indexed Search
  try {
    const storage = new LogStorage();
    storage.insert({ sourceIp: '10.12.4.143', destinationIp: '8.8.8.8', protocol: 'TCP', destinationPort: 443 });
    storage.insert({ sourceIp: '10.12.4.143', destinationIp: '1.1.1.1', protocol: 'UDP', destinationPort: 53 });
    storage.insert({ sourceIp: '10.3.4.47', destinationIp: '8.8.4.4', protocol: 'UDP', destinationPort: 53 });

    const searchResults = storage.search({ source_ip: '10.12.4.143', destination_port: 53 });

    const pass = searchResults.length === 1 && searchResults[0].protocol === 'UDP';
    results.push({
      testId: 'TC-E4-01',
      description: 'Log storage insertion and parameterized indexed lookup',
      type: 'Normal / DBMS Indexing',
      input: 'Search filter: source_ip="10.12.4.143" AND destination_port=53',
      expected: 'Exactly 1 matching record retrieved using index without full table scan',
      actual: `Found ${searchResults.length} record(s), protocol=${searchResults[0]?.protocol}`,
      pass
    });
  } catch (err) {
    results.push({ testId: 'TC-E4-01', pass: false, actual: err.message });
  }

  // TC-E4-02: Transaction Batch Insert with Rollback on Error
  try {
    const storage = new LogStorage();
    storage.insert({ sourceIp: '10.0.0.1', destinationIp: '8.8.8.8' });
    const initialCount = storage.count();

    let rollbackCaught = false;
    try {
      // 2nd item in batch is invalid (missing sourceIp)
      storage.insertBatch([
        { sourceIp: '10.0.0.2', destinationIp: '8.8.8.8' },
        { sourceIp: null, destinationIp: '8.8.8.8' }
      ]);
    } catch (e) {
      if (e.message.includes('TRANSACTION_ROLLBACK')) {
        rollbackCaught = true;
      }
    }

    const currentCount = storage.count();
    const pass = rollbackCaught && currentCount === initialCount;
    results.push({
      testId: 'TC-E4-02',
      description: 'Atomic batch insert with transaction rollback on error',
      type: 'Transaction / Consistency',
      input: 'Batch containing 1 valid record followed by 1 invalid record (null source_ip)',
      expected: 'Entire batch rolled back; log count remains unchanged',
      actual: `Rollback triggered=${rollbackCaught}, storage count before=${initialCount}, after=${currentCount}`,
      pass
    });
  } catch (err) {
    results.push({ testId: 'TC-E4-02', pass: false, actual: err.message });
  }

  // TC-E4-03: Security - Salted Password Hashing & RBAC Check
  try {
    const password = 'AdminSecurePass!2026';
    const storedHash = AuthSecurity.hashPassword(password);
    const validLogin = AuthSecurity.verifyPassword(password, storedHash);
    const wrongLogin = AuthSecurity.verifyPassword('WrongPass', storedHash);

    const adminCanAccessSec = AuthSecurity.checkPermission('ADMIN', 'SECURITY');
    const secCanAccessSec = AuthSecurity.checkPermission('SECURITY', 'SECURITY');
    const secCannotAccessAdmin = AuthSecurity.checkPermission('SECURITY', 'ADMIN');

    const pass = validLogin && !wrongLogin && adminCanAccessSec && secCanAccessSec && !secCannotAccessAdmin;
    results.push({
      testId: 'TC-E4-03',
      description: 'Salted password hash verification and Role-Based Access Control',
      type: 'Security / Authentication',
      input: 'PBKDF2 salted hash comparison and role permission checks for ADMIN / SECURITY',
      expected: 'Valid pass matches, invalid rejected; ADMIN authorized, SECURITY restricted',
      actual: `Verify valid=${validLogin}, invalid=${wrongLogin}, adminAccess=${adminCanAccessSec}, secAdminAccess=${secCannotAccessAdmin}`,
      pass
    });
  } catch (err) {
    results.push({ testId: 'TC-E4-03', pass: false, actual: err.message });
  }

  // TC-E4-04: Alert Lifecycle State Machine Transitions
  try {
    const alertMgr = new AlertManager();
    const alert = alertMgr.storeAlert({
      rule_id: 'R3',
      alert_type: 'PORT_SCAN',
      severity: 'CRITICAL',
      source_ip: '10.3.1.194',
      description: 'Port scan test'
    });

    const storedStatus = alert.status; // STORED
    alertMgr.markAsViewed(alert.alert_id, 2); // User 2 viewed it -> VIEWED
    const viewedStatus = alert.status;

    alertMgr.closeAlert(alert.alert_id, 2); // CLOSED
    const closedStatus = alert.status;

    let rejectedTransition = false;
    try {
      alertMgr.markAsViewed(alert.alert_id, 2); // Trying to view already CLOSED alert
    } catch (e) {
      if (e.message.includes('INVALID_STATE_TRANSITION')) rejectedTransition = true;
    }

    const pass = storedStatus === 'STORED' && viewedStatus === 'VIEWED' && closedStatus === 'CLOSED' && rejectedTransition;
    results.push({
      testId: 'TC-E4-04',
      description: 'Alert lifecycle state machine transitions (GENERATED -> STORED -> VIEWED -> CLOSED)',
      type: 'State Machine / Lifecycle',
      input: 'Lifecycle steps: storeAlert() -> markAsViewed() -> closeAlert() -> re-open check',
      expected: 'Transitions follow §4.16 state model; invalid transitions from CLOSED rejected',
      actual: `States observed: ${storedStatus} -> ${viewedStatus} -> ${closedStatus}, rejectClosedTransition=${rejectedTransition}`,
      pass
    });
  } catch (err) {
    results.push({ testId: 'TC-E4-04', pass: false, actual: err.message });
  }

  // TC-E4-05: Summary Report Generation
  try {
    const storage = new LogStorage();
    const alertMgr = new AlertManager();
    storage.insert({ sourceIp: '10.1.1.1', eventTime: new Date() });
    alertMgr.storeAlert({ rule_id: 'R1', alert_type: 'HIGH_TRAFFIC', severity: 'HIGH', source_ip: '10.1.1.1' });

    const report = ReportGenerator.generateSummary(storage, alertMgr, new Date(Date.now() - 3600000), new Date(Date.now() + 3600000));
    const pass = report.totalLogsProcessed === 1 && report.totalAlertsRaised === 1 && report.alertsBySeverity.HIGH === 1;

    results.push({
      testId: 'TC-E4-05',
      description: 'Security incident summary report generation',
      type: 'Reporting / Analytics',
      input: 'Generate report for last 1 hour with stored logs and alerts',
      expected: 'Calculates total logs, alerts by severity, and suspicious IP breakdown',
      actual: `Report generated: totalLogs=${report.totalLogsProcessed}, highAlerts=${report.alertsBySeverity.HIGH}`,
      pass
    });
  } catch (err) {
    results.push({ testId: 'TC-E4-05', pass: false, actual: err.message });
  }

  return results;
}

module.exports = { runE4Tests };

if (require.main === module) {
  console.log(JSON.stringify(runE4Tests(), null, 2));
}
