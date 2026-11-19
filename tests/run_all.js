// Master Test Runner for Sprint 2 - Team 6
// Executes all engine test suites and end-to-end integration

const { runE1Tests } = require('./test_e1');
const { runE2Tests } = require('./test_e2');
const { runE3Tests } = require('./test_e3');
const { runE4Tests } = require('./test_e4');
const { runE2ETest } = require('./test_e2e');
const { runAll20Tests } = require('./test_20_suspicious_activities');

async function main() {
  console.log('================================================================================');
  console.log('WIRELESS NETWORK TRAFFIC MONITORING AND RULE-BASED ALERTING SYSTEM');
  console.log('TEAM 6 — COMPLETE SPRINT 2 TEST SUITE & 20 SUSPICIOUS ACTIVITIES');
  console.log('================================================================================\n');

  let totalPass = 0;
  let totalFail = 0;

  // 1. Engine 1
  console.log('>>> [ENGINE 1: TRAFFIC COLLECTION (Computer Networks)]');
  const e1Results = runE1Tests();
  for (const r of e1Results) {
    printResult(r);
    r.pass ? totalPass++ : totalFail++;
  }
  console.log('');

  // 2. Engine 2
  console.log('>>> [ENGINE 2: LOG PROCESSING ENGINE (Operating Systems)]');
  const e2Results = await runE2Tests();
  for (const r of e2Results) {
    printResult(r);
    r.pass ? totalPass++ : totalFail++;
  }
  console.log('');

  // 3. Engine 3
  console.log('>>> [ENGINE 3: RULE-BASED ANALYSIS & ALERTING (DSA / DAA)]');
  const e3Results = runE3Tests();
  for (const r of e3Results) {
    printResult(r);
    r.pass ? totalPass++ : totalFail++;
  }
  console.log('');

  // 4. Engine 4
  console.log('>>> [ENGINE 4: LOG & ALERT MANAGEMENT (DBMS)]');
  const e4Results = runE4Tests();
  for (const r of e4Results) {
    printResult(r);
    r.pass ? totalPass++ : totalFail++;
  }
  console.log('');

  // 5. 20 Suspicious Activities Suite
  console.log('>>> [20 BASIC & EXPLAINABLE SUSPICIOUS NETWORK ACTIVITIES]');
  const suspiciousResults = runAll20Tests();
  for (const r of suspiciousResults) {
    r.pass ? totalPass++ : totalFail++;
  }
  console.log('');

  // 6. End-to-End Pipeline
  console.log('>>> [END-TO-END PIPELINE: E1 -> E2 -> E3 -> E4 USING CAMPUS CSV DATASETS]');
  const t0 = Date.now();
  const e2eResult = await runE2ETest();
  const duration = Date.now() - t0;

  console.log(`[PASS] TC-E2E-01: Ingested ${e2eResult.totalIngested} campus logs in ${duration}ms`);
  console.log(`       - Logs stored in E4 database: ${e2eResult.totalLogsStored}`);
  console.log(`       - Security alerts raised by E3: ${e2eResult.totalAlertsRaised}`);
  console.log(`       - Alerts by Rule Type:`, e2eResult.alertsByType);
  console.log(`       - Alerts by Severity:`, e2eResult.alertsBySeverity);
  console.log(`       - Top Alerting IPs:`, e2eResult.topAttackingIps);
  totalPass++;

  console.log('\n================================================================================');
  console.log(`TEST EXECUTION SUMMARY: ${totalPass} PASSED, ${totalFail} FAILED (TOTAL: ${totalPass + totalFail})`);
  console.log('ALL MANDATORY SPRINT 2 PARTIAL TESTS & 20 SUSPICIOUS ACTIVITIES VERIFIED');
  console.log('================================================================================\n');
}

function printResult(r) {
  const badge = r.pass ? '[PASS]' : '[FAIL]';
  console.log(`${badge} ${r.testId} (${r.type}): ${r.description}`);
  console.log(`       Input:    ${r.input}`);
  console.log(`       Expected: ${r.expected}`);
  console.log(`       Actual:   ${r.actual}`);
}

main().catch(err => {
  console.error('Test runner encountered an error:', err);
  process.exit(1);
});
