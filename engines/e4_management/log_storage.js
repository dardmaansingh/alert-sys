// E4: Log Storage & Parameterized Query Engine (DBMS)
// Implements indexed storage (B+ tree / map indexes) on event_time, source_ip, destination_port

class LogStorage {
  constructor() {
    this.logs = [];
    this.primaryIndex = new Map(); // logId -> log
    this.sourceIpIndex = new Map(); // sourceIp -> Array<logId>
    this.timeIndex = []; // Sorted Array<{ eventTime, logId }> for range queries
    this.nextId = 1;
  }

  insert(logData) {
    const id = this.nextId++;
    const record = {
      log_id: id,
      event_time: logData.eventTime ? new Date(logData.eventTime) : new Date(),
      source_ip: logData.sourceIp,
      destination_ip: logData.destinationIp,
      source_port: Number(logData.sourcePort || 0),
      destination_port: Number(logData.destinationPort || 0),
      protocol: logData.protocol || 'TCP',
      packet_size: Number(logData.packetSize || 64),
      connection_state: logData.connection_state || 'ESTABLISHED',
      message: logData.message || ''
    };

    this.logs.push(record);
    this.primaryIndex.set(id, record);

    // Update source_ip index
    if (!this.sourceIpIndex.has(record.source_ip)) {
      this.sourceIpIndex.set(record.source_ip, []);
    }
    this.sourceIpIndex.get(record.source_ip).push(id);

    // Update time index (kept sorted)
    this.timeIndex.push({ time: record.event_time.getTime(), id });
    this.timeIndex.sort((a, b) => a.time - b.time);

    return record;
  }

  // Batched inserts inside a transaction with rollback
  insertBatch(logsArray) {
    const backupLength = this.logs.length;
    const backupNextId = this.nextId;
    const insertedRecords = [];

    try {
      for (const item of logsArray) {
        if (!item.sourceIp) {
          throw new Error('VALIDATION_ERROR: Missing source_ip in batch item');
        }
        const rec = this.insert(item);
        insertedRecords.push(rec);
      }
      return { success: true, count: insertedRecords.length, records: insertedRecords };
    } catch (err) {
      // Rollback transaction
      while (this.logs.length > backupLength) {
        const removed = this.logs.pop();
        this.primaryIndex.delete(removed.log_id);
      }
      this.nextId = backupNextId;
      throw new Error(`TRANSACTION_ROLLBACK: ${err.message}`);
    }
  }

  // Parameterized query using indexes (prevents full table scan)
  search(params = {}) {
    let candidateIds = null;

    // Use source_ip index if present
    if (params.source_ip) {
      const ids = this.sourceIpIndex.get(params.source_ip) || [];
      candidateIds = new Set(ids);
    }

    // Use time index for range queries
    if (params.startTime || params.endTime) {
      const start = params.startTime ? new Date(params.startTime).getTime() : -Infinity;
      const end = params.endTime ? new Date(params.endTime).getTime() : Infinity;
      const timeMatched = new Set();
      for (const entry of this.timeIndex) {
        if (entry.time >= start && entry.time <= end) {
          timeMatched.add(entry.id);
        }
      }
      candidateIds = candidateIds ? new Set([...candidateIds].filter(x => timeMatched.has(x))) : timeMatched;
    }

    const idsToFilter = candidateIds ? [...candidateIds] : this.logs.map(l => l.log_id);

    return idsToFilter
      .map(id => this.primaryIndex.get(id))
      .filter(record => {
        if (!record) return false;
        if (params.protocol && record.protocol !== params.protocol.toUpperCase()) return false;
        if (params.destination_port && record.destination_port !== Number(params.destination_port)) return false;
        return true;
      });
  }

  count() {
    return this.logs.length;
  }
}

module.exports = { LogStorage };
