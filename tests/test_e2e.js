// End-to-End Integration Pipeline Test (E1 -> E2 -> E3 -> E4)
// Feeds actual campus demonstration datasets from logs/ through the entire system

const fs = require('fs');
const path = require('path');
const { PacketParser } = require('../engines/e1_collection');
const { BoundedQueue, WorkerPool } = require('../engines/e2_processing');
const { RuleEngine } = require('../engines/e3_detection');
const { LogStorage, AlertManager, ReportGenerator } = require('../engines/e4_management');

function parseCsv(filePath) {
  const content = fs.readFileSync(filePath, 'utf8');
  const lines = content.split('\n').filter(l => l.trim().length > 0);
  const header = lines[0].split(',').map(h => h.trim());

  return lines.slice(1).map(line => {
    // Simple CSV parser respecting quoted commas
    const values = [];
    let insideQuote = false;
    let curr = '';
    for (let i = 0; i < line.length; i++) {
      const char = line[i];
      if (char === '"') {
        insideQuote = !insideQuote;
      } else if (char === ',' && !insideQuote) {
        values.push(curr.trim());
        curr = '';
      } else {
        curr += char;
      }
    }
    values.push(curr.trim());

    const row = {};
    header.forEach((h, idx) => {
      row[h] = values[idx] || '';
    });
    return row;
  });
}

async function runE2ETest() {
  const logsDir = path.resolve(__dirname, '../logs');
  const highTrafficCsv = path.join(logsDir, 'high_traffic_logs.csv');
  const dnsCsv = path.join(logsDir, 'dns_activity_logs.csv');
  const portScanCsv = path.join(logsDir, 'port_scan_simulation_logs.csv');

  const highTrafficRows = parseCsv(highTrafficCsv);
  const dnsRows = parseCsv(dnsCsv);
  const portScanRows = parseCsv(portScanCsv);

  // Setup pipeline components
  const queue = new BoundedQueue(1000);
  const ruleEngine = new RuleEngine();
  const logStorage = new LogStorage();
  const alertManager = new AlertManager();

  const generatedAlerts = [];

  // E2 Worker Consumer callback
  const workerPool = new WorkerPool(queue, 4, async (processedLog) => {
    // 1. E4 stores the processed log
    const storedLog = logStorage.insert(processedLog);

    // 2. E3 analyzes the log against rules
    const alerts = ruleEngine.processLog({
      ...processedLog,
      _id: storedLog.log_id
    });

    // 3. E4 stores any alerts generated
    for (const a of alerts) {
      const storedAlert = alertManager.storeAlert(a);
      generatedAlerts.push(storedAlert);
    }
  });

  workerPool.start();

  // Combine and ingest rows
  const allRows = [
    ...highTrafficRows.map(r => ({ ...r, _sourceFile: 'high_traffic' })),
    ...dnsRows.map(r => ({ ...r, _sourceFile: 'dns_activity' })),
    ...portScanRows.map(r => ({ ...r, _sourceFile: 'port_scan' }))
  ];

  // Feed through E1 Packet Parser and into E2 Queue
  for (const row of allRows) {
    const rawData = {
      sourceIp: row.Source_IP,
      destinationIp: row.Destination_IP,
      sourcePort: parseInt(row.Source_Port || '0', 10),
      destinationPort: parseInt(row.Destination_Port || '0', 10),
      protocol: row.Protocol || 'TCP',
      packetSize: parseInt(row.Bytes_Transferred || row.Packet_Count || '64', 10),
      eventTime: row.Timestamp,
      message: `LogType=${row.Log_Type} SSID=${row.SSID_SIMULATED || 'N/A'}`
    };

    const parsedPacket = PacketParser.parse(rawData);
    await queue.enqueue(parsedPacket);
  }

  // Wait for queue to drain and workers to finish
  while (queue.size() > 0) {
    await new Promise(r => setTimeout(r, 50));
  }
  await new Promise(r => setTimeout(r, 200));
  await workerPool.stop();

  // Generate audit summary
  const report = ReportGenerator.generateSummary(
    logStorage,
    alertManager,
    new Date(0),
    new Date()
  );

  return {
    totalIngested: allRows.length,
    totalLogsStored: logStorage.count(),
    totalAlertsRaised: alertManager.getAll().length,
    alertsByType: report.alertsByType,
    alertsBySeverity: report.alertsBySeverity,
    topAttackingIps: report.topSuspiciousIps
  };
}

module.exports = { runE2ETest };

if (require.main === module) {
  runE2ETest().then(res => console.log(JSON.stringify(res, null, 2)));
}
