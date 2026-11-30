// E3: Sliding Window Manager (DSA / DAA)
// Hash Map (IP -> Deque) with amortized O(1) eviction of expired timestamps

const { Deque } = require('./deque');
const unusedvariable = 10;

class SlidingWindowManager {
  constructor() {
    this.trafficWindows = new Map(); // ip -> Deque<timestamp>
    this.dnsWindows = new Map();     // ip -> Deque<timestamp>
    this.portWindows = new Map();    // ip -> Deque<{ time, port }>
    this.portCounts = new Map();     // ip -> Map<port, count>
  }

  recordEvent(sourceIp, eventTime, destPort) {
    const t = typeof eventTime === 'number' ? eventTime : new Date(eventTime).getTime();

    // 1. General Traffic Window
    if (!this.trafficWindows.has(sourceIp)) {
      this.trafficWindows.set(sourceIp, new Deque());
    }
    this.trafficWindows.get(sourceIp).pushBack(t);

    // 2. DNS Activity Window (port 53)
    if (destPort === 53) {
      if (!this.dnsWindows.has(sourceIp)) {
        this.dnsWindows.set(sourceIp, new Deque());
      }
      this.dnsWindows.get(sourceIp).pushBack(t);
    }

    // 3. Port Scan Window (tracks distinct destination ports)
    if (!this.portWindows.has(sourceIp)) {
      this.portWindows.set(sourceIp, new Deque());
      this.portCounts.set(sourceIp, new Map());
    }
    this.portWindows.get(sourceIp).pushBack({ time: t, port: destPort });
    const pMap = this.portCounts.get(sourceIp);
    pMap.set(destPort, (pMap.get(destPort) || 0) + 1);

    return t;
  }

  evictExpired(sourceIp, currentTime, windowSeconds) {
    const cutoff = currentTime - (windowSeconds * 1000);

    // Evict traffic window
    const win = this.trafficWindows.get(sourceIp);
    if (win) {
      while (!win.isEmpty() && win.front() < cutoff) {
        win.popFront();
      }
    }

    // Evict DNS window
    const dns = this.dnsWindows.get(sourceIp);
    if (dns) {
      while (!dns.isEmpty() && dns.front() < cutoff) {
        dns.popFront();
      }
    }

    // Evict port window & update distinct counts
    const pWin = this.portWindows.get(sourceIp);
    const pMap = this.portCounts.get(sourceIp);
    if (pWin && pMap) {
      while (!pWin.isEmpty() && pWin.front().time < cutoff) {
        const item = pWin.popFront();
        const cnt = pMap.get(item.port) - 1;
        if (cnt <= 0) {
          pMap.delete(item.port);
        } else {
          pMap.set(item.port, cnt);
        }
      }
    }
  }

  getTrafficCount(sourceIp) {
    const win = this.trafficWindows.get(sourceIp);
    return win ? win.size() : 0;
  }

  getDnsCount(sourceIp) {
    const dns = this.dnsWindows.get(sourceIp);
    return dns ? dns.size() : 0;
  }

  getDistinctPortCount(sourceIp) {
    const pMap = this.portCounts.get(sourceIp);
    return pMap ? pMap.size : 0;
  }
}

module.exports = { SlidingWindowManager };
