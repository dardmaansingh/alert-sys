// E2: Multi-Threaded Worker Pool (Operating Systems)
// Fixed worker pool processing syslog events concurrently from the bounded queue

class WorkerPool {
  constructor(queue, numWorkers = 4, onProcess = null) {
    this.queue = queue;
    this.numWorkers = numWorkers;
    this.onProcess = onProcess;
    this.workers = [];
    this.isRunning = false;
    this.processedCount = 0;
    this.errors = [];
  }

  start() {
    this.isRunning = true;
    for (let i = 0; i < this.numWorkers; i++) {
      this.workers.push(this._runWorker(i + 1));
    }
  }

  async _runWorker(workerId) {
    while (this.isRunning) {
      try {
        const item = await this.queue.dequeue();
        if (item === null) break; // Queue closed

        const processed = this._parseSyslogToProcessedLog(item, workerId);
        this.processedCount++;

        if (this.onProcess) {
          await this.onProcess(processed);
        }
      } catch (err) {
        this.errors.push({ workerId, error: err.message, time: new Date() });
      }
    }
  }

  _parseSyslogToProcessedLog(item, workerId) {
    // If raw syslog string, parse key-values
    if (typeof item === 'string') {
      const srcMatch = item.match(/src=([^\s]+)/);
      const dstMatch = item.match(/dst=([^\s]+)/);
      const protoMatch = item.match(/proto=([^\s]+)/);
      const sportMatch = item.match(/sport=([0-9]+)/);
      const dportMatch = item.match(/dport=([0-9]+)/);
      const sizeMatch = item.match(/size=([0-9]+)/);

      return {
        eventTime: new Date(),
        sourceIp: srcMatch ? srcMatch[1] : '0.0.0.0',
        destinationIp: dstMatch ? dstMatch[1] : '0.0.0.0',
        protocol: protoMatch ? protoMatch[1].toUpperCase() : 'TCP',
        sourcePort: sportMatch ? parseInt(sportMatch[1], 10) : 0,
        destinationPort: dportMatch ? parseInt(dportMatch[1], 10) : 0,
        packetSize: sizeMatch ? parseInt(sizeMatch[1], 10) : 64,
        message: item,
        processedByWorker: workerId,
        processedAt: new Date()
      };
    }

    // Already parsed object or data wrapper from E1
    const data = item.data || item;
    const srcIp = data.sourceIp || (data.ip && data.ip.sourceIp) || '0.0.0.0';
    const dstIp = data.destinationIp || (data.ip && data.ip.destinationIp) || '0.0.0.0';
    const proto = (data.protocol || (data.transport && data.transport.protocol) || 'TCP').toUpperCase();
    const sport = Number(data.sourcePort || (data.transport && data.transport.sourcePort) || 0);
    const dport = Number(data.destinationPort || (data.transport && data.transport.destinationPort) || 0);
    const psize = Number(data.packetSize || (data.ip && data.ip.packetSize) || data.bytesTransferred || 64);

    return {
      eventTime: data.eventTime ? new Date(data.eventTime) : (data.timestamp ? new Date(data.timestamp) : new Date()),
      sourceIp: srcIp,
      destinationIp: dstIp,
      protocol: proto,
      sourcePort: sport,
      destinationPort: dport,
      packetSize: psize,
      message: data.message || (data.rawPayload) || `Processed packet from ${srcIp}`,
      dnsQuery: data.dnsQuery || null,
      ssid: data.ssid || null,
      bssid: data.bssid || null,
      processedByWorker: workerId,
      processedAt: new Date()
    };
  }

  async stop() {
    this.isRunning = false;
    this.queue.close();
    await Promise.all(this.workers);
  }
}

module.exports = { WorkerPool };
