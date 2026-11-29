// E2: Log Processing Engine (Worker Model with Concurrency & Shared Counters)
// 1. A receiver thread takes syslog messages and puts them in a bounded queue.
// 2. Several worker threads take events from the queue in parallel.
// 3. Each worker updates shared counters for that event's source IP, protected by a lock (mutex).
//    Counters include: connections, distinct_ports, bytes, and failed_connections.
// 4. A timer closes the time window (e.g. 5 min, or configurable interval) and produces summaries.
//    Output: one summary per source IP per window (e.g. 10.0.0.5: 40 distinct ports, 312 connections, 18 failed, 5 min window).
// 5. Data handoff:
//    - Sends summaries in batches to E3 (batch JSON)
//    - Forwards raw structured events to E4 (database full logs)

const { BoundedQueue, Mutex } = require('./bounded_queue');

class E2Engine {
  constructor(options = {}) {
    this.queueCapacity = options.queueCapacity || 200;
    this.queue = new BoundedQueue(this.queueCapacity);
    this.numWorkers = options.numWorkers || 4;
    this.windowSeconds = options.windowSeconds || 300; // default 5 minutes (300s)
    this.windowLabel = options.windowLabel || '5 min window';

    // Shared counters per source IP, protected by a mutex lock
    this.counterLock = new Mutex();
    this.ipCounters = new Map();
    // ip -> { connections: number, distinct_ports: Set<number>, bytes: number, failed_connections: number, firstSeen: Date, lastSeen: Date }

    // Raw events buffer for forwarding to E4
    this.rawEventsBuffer = [];

    // Summaries produced
    this.generatedSummaries = [];

    // Handlers to forward data to E3 and E4
    this.onSummaryBatch = options.onSummaryBatch || null; // E2 -> E3
    this.onRawEvent = options.onRawEvent || null;         // E2 -> E4

    this.isRunning = false;
    this.workers = [];
    this.windowTimer = null;

    this.stats = {
      receivedSyslogCount: 0,
      processedByWorkersCount: 0,
      summariesGeneratedCount: 0,
      eventsForwardedToE4: 0
    };
  }

  // Receiver method: takes syslog message (or clean structured event with syslog) and puts in bounded queue
  async receive(syslogMessage) {
    this.stats.receivedSyslogCount++;
    await this.queue.enqueue(syslogMessage);
    return true;
  }

  start() {
    if (this.isRunning) return;
    this.isRunning = true;

    // Start worker pool (parallel consumers)
    for (let i = 0; i < this.numWorkers; i++) {
      this.workers.push(this._workerLoop(i + 1));
    }

    // Start window flush timer
    if (this.windowSeconds > 0) {
      this.windowTimer = setInterval(() => {
        this.flushWindow();
      }, this.windowSeconds * 1000);
    }
  }

  stop() {
    this.isRunning = false;
    if (this.windowTimer) {
      clearInterval(this.windowTimer);
      this.windowTimer = null;
    }
    this.queue.close();
  }

  // Parse syslog message into structured event
  _parseSyslog(item) {
    if (typeof item === 'object' && item.src_ip) {
      return item; // already clean structured event
    }
    if (typeof item === 'object' && item.sourceIp) {
      return {
        time: item.eventTime ? new Date(item.eventTime).toISOString() : new Date().toISOString(),
        src_ip: item.sourceIp,
        dst_ip: item.destinationIp || '0.0.0.0',
        src_port: item.sourcePort || 0,
        dst_port: item.destinationPort || 0,
        protocol: (item.protocol || 'TCP').toLowerCase(),
        bytes: item.packetSize || item.bytes || 64,
        connection_state: item.connection_state || item.status || 'ESTABLISHED'
      };
    }

    const str = String(item);
    const srcMatch = str.match(/src=([^\s]+)/);
    const dstMatch = str.match(/dst=([^\s]+)/);
    const protoMatch = str.match(/proto=([^\s]+)/);
    const sportMatch = str.match(/sport=([0-9]+)/);
    const dportMatch = str.match(/dport=([0-9]+)/);
    const sizeMatch = str.match(/size=([0-9]+)/);
    const stateMatch = str.match(/state=([^\s]+)/);

    return {
      time: new Date().toISOString(),
      src_ip: srcMatch ? srcMatch[1] : '0.0.0.0',
      dst_ip: dstMatch ? dstMatch[1] : '0.0.0.0',
      src_port: sportMatch ? parseInt(sportMatch[1], 10) : 0,
      dst_port: dportMatch ? parseInt(dportMatch[1], 10) : 0,
      protocol: protoMatch ? protoMatch[1].toLowerCase() : 'tcp',
      bytes: sizeMatch ? parseInt(sizeMatch[1], 10) : 64,
      connection_state: stateMatch ? stateMatch[1] : (str.includes('FAILED') ? 'FAILED' : 'ESTABLISHED'),
      rawSyslog: str
    };
  }

  // Parallel worker loop
  async _workerLoop(workerId) {
    while (this.isRunning) {
      try {
        const item = await this.queue.dequeue();
        if (item === null) break;

        const event = this._parseSyslog(item);
        event.processedByWorker = workerId;

        // Thread-safe update of shared counters per source IP using Mutex
        const unlock = await this.counterLock.acquire();
        try {
          const ip = event.src_ip;
          if (!this.ipCounters.has(ip)) {
            this.ipCounters.set(ip, {
              connections: 0,
              distinct_ports: new Set(),
              bytes: 0,
              failed_connections: 0,
              firstSeen: new Date(event.time),
              lastSeen: new Date(event.time)
            });
          }

          const counter = this.ipCounters.get(ip);
          counter.connections += 1;
          if (event.dst_port) {
            counter.distinct_ports.add(Number(event.dst_port));
          }
          counter.bytes += Number(event.bytes || 64);
          if (event.connection_state === 'FAILED' || event.connection_state === 'REJECTED' || event.failed) {
            counter.failed_connections += 1;
          }
          counter.lastSeen = new Date(event.time);
        } finally {
          unlock();
        }

        this.stats.processedByWorkersCount++;

        // Forward raw structured event to E4 (so database has the full logs)
        this.rawEventsBuffer.push(event);
        this.stats.eventsForwardedToE4++;
        if (this.onRawEvent) {
          try {
            await this.onRawEvent(event);
          } catch (err) {
            console.error('Error forwarding raw event to E4:', err.message);
          }
        }
      } catch (err) {
        if (!this.isRunning) break;
        console.error(`Worker ${workerId} error:`, err.message);
      }
    }
  }

  // Close the time window and produce summaries
  async flushWindow() {
    const unlock = await this.counterLock.acquire();
    let currentCounters;
    try {
      currentCounters = new Map(this.ipCounters);
      // Reset counters for the next window
      this.ipCounters.clear();
    } finally {
      unlock();
    }

    if (currentCounters.size === 0) {
      return [];
    }

    const summaries = [];
    const windowEnd = new Date();
    const windowStart = new Date(windowEnd.getTime() - this.windowSeconds * 1000);

    for (const [ip, c] of currentCounters.entries()) {
      const distinctCount = c.distinct_ports.size;
      const summary = {
        source_ip: ip,
        distinct_ports: distinctCount,
        distinct_ports_list: Array.from(c.distinct_ports).slice(0, 50),
        connections: c.connections,
        bytes: c.bytes,
        failed_connections: c.failed_connections,
        window: this.windowLabel,
        window_seconds: this.windowSeconds,
        window_start: windowStart.toISOString(),
        window_end: windowEnd.toISOString(),
        formatted: `${ip}: ${distinctCount} distinct ports, ${c.connections} connections, ${c.bytes} bytes, ${c.failed_connections} failed, ${this.windowLabel}`
      };
      summaries.push(summary);
      this.generatedSummaries.push(summary);
      this.stats.summariesGeneratedCount++;
    }

    // Pass summaries batch to E3
    if (this.onSummaryBatch && summaries.length > 0) {
      try {
        await this.onSummaryBatch(summaries);
      } catch (err) {
        console.error('Error forwarding summaries to E3:', err.message);
      }
    }

    return summaries;
  }

  getSummaries() {
    return [...this.generatedSummaries];
  }

  getRawEvents() {
    return [...this.rawEventsBuffer];
  }

  getStats() {
    return {
      ...this.stats,
      currentQueueSize: this.queue.size(),
      activeTrackedIps: this.ipCounters.size
    };
  }

  reset() {
    this.ipCounters.clear();
    this.rawEventsBuffer = [];
    this.generatedSummaries = [];
    this.stats = {
      receivedSyslogCount: 0,
      processedByWorkersCount: 0,
      summariesGeneratedCount: 0,
      eventsForwardedToE4: 0
    };
  }
}

module.exports = {
  E2Engine
};
