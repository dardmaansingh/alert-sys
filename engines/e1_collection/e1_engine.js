// E1: Capture and Clean Engine (no threads needed)
// 1. Captures raw traffic from the network.
// 2. Applies the BPF filter so unwanted packets are dropped early.
// 3. Parses each packet into structured fields: time, src_ip, dst_ip, src_port, dst_port, protocol, bytes, connection_state.
// 4. Validates each record and removes duplicates.
// 5. Sends each clean record as a syslog message to E2.
// Output: one clean, structured event per connection (e.g., 10.0.0.5 -> 8.8.8.8, port 53, udp, 120 bytes)

const { BpfFilter, PacketParser } = require('./packet_parser');
const { SyslogEmitter } = require('./syslog_emitter');

class E1Engine {
  constructor(options = {}) {
    this.bpfFilter = new BpfFilter(options.bpfRules || {
      // Allow typical monitored protocols and campus traffic by default
      protocols: ['TCP', 'UDP', 'ICMP']
    });
    this.emitter = new SyslogEmitter(options.emitterOptions || {});
    this.dedupCache = new Map(); // key -> timestamp (for deduplication within window)
    this.dedupWindowMs = options.dedupWindowMs || 2000; // 2s deduplication window
    this.processedStats = {
      totalReceived: 0,
      droppedByBpf: 0,
      duplicatesDropped: 0,
      validationErrors: 0,
      cleanEventsSent: 0
    };
  }

  // Deduplication check
  _isDuplicate(key, now) {
    // Clean up expired entries periodically
    if (this.dedupCache.size > 1000) {
      for (const [k, ts] of this.dedupCache.entries()) {
        if (now - ts > this.dedupWindowMs) {
          this.dedupCache.delete(k);
        }
      }
    }

    if (this.dedupCache.has(key)) {
      const prevTs = this.dedupCache.get(key);
      if (now - prevTs <= this.dedupWindowMs) {
        return true;
      }
    }
    this.dedupCache.set(key, now);
    return false;
  }

  // Process a raw packet through the complete E1 pipeline
  processPacket(rawPacket) {
    this.processedStats.totalReceived++;

    // 1 & 3: Parse and validate packet into structured fields
    let parsed;
    try {
      parsed = PacketParser.parse(rawPacket);
    } catch (err) {
      this.processedStats.validationErrors++;
      return {
        status: 'DROPPED',
        reason: 'VALIDATION_FAILED',
        error: err.message
      };
    }

    // 2: Apply BPF filter early
    if (!this.bpfFilter.evaluate(parsed)) {
      this.processedStats.droppedByBpf++;
      return {
        status: 'DROPPED',
        reason: 'BPF_FILTER_REJECTED',
        packet: parsed
      };
    }

    // Extract structured fields
    const time = parsed.timestamp || new Date();
    const src_ip = parsed.ip.sourceIp;
    const dst_ip = parsed.ip.destinationIp;
    const src_port = parsed.transport.sourcePort;
    const dst_port = parsed.transport.destinationPort;
    const protocol = parsed.protocol.toLowerCase();
    const bytes = parsed.ip.packetSize || 64;
    const connection_state = rawPacket.connection_state || rawPacket.state || (
      rawPacket.failed || rawPacket.status === 'FAILED' ? 'FAILED' : 'ESTABLISHED'
    );

    // 4: Validate fields and check duplicates
    if (!src_ip || !dst_ip) {
      this.processedStats.validationErrors++;
      return { status: 'DROPPED', reason: 'INVALID_IP_ADDRESS' };
    }

    const dedupKey = `${src_ip}:${src_port}->${dst_ip}:${dst_port}:${protocol}:${bytes}`;
    const now = Date.now();
    if (this._isDuplicate(dedupKey, now)) {
      this.processedStats.duplicatesDropped++;
      return { status: 'DROPPED', reason: 'DUPLICATE_PACKET' };
    }

    // Structured clean event per connection
    const cleanEvent = {
      time: time instanceof Date ? time.toISOString() : new Date(time).toISOString(),
      src_ip,
      dst_ip,
      src_port,
      dst_port,
      protocol,
      bytes,
      connection_state,
      description: `${src_ip} → ${dst_ip}, port ${dst_port}, ${protocol}, ${bytes} bytes (${connection_state})`
    };

    // 5: Format clean record as syslog message for E2
    const syslogPayload = `<134>1 ${cleanEvent.time} campus-ap netmon - - src=${src_ip} dst=${dst_ip} sport=${src_port} dport=${dst_port} proto=${protocol.toUpperCase()} size=${bytes} state=${connection_state}`;
    
    cleanEvent.syslog = syslogPayload;
    this.processedStats.cleanEventsSent++;

    return {
      status: 'CLEAN',
      cleanEvent,
      syslog: syslogPayload
    };
  }

  getStats() {
    return { ...this.processedStats };
  }

  reset() {
    this.dedupCache.clear();
    this.processedStats = {
      totalReceived: 0,
      droppedByBpf: 0,
      duplicatesDropped: 0,
      validationErrors: 0,
      cleanEventsSent: 0
    };
  }
}

module.exports = {
  E1Engine
};
