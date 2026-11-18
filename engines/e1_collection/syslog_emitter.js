// E1: Syslog Event Generator & UDP Emitter (Computer Networks)
// Generates standard syslog events and transmits over UDP socket

const dgram = require('dgram');

class SyslogEmitter {
  constructor(options = {}) {
    this.facility = options.facility || 16; // local0
    this.severity = options.severity || 6;  // informational
    this.host = options.host || '127.0.0.1';
    this.port = options.port || 5140;
    this.socket = null;
  }

  format(parsedPacket) {
    const pri = (this.facility * 8) + this.severity;
    const timeStr = parsedPacket.timestamp.toISOString().replace('T', ' ').slice(0, 19);
    const srcIp = parsedPacket.ip.sourceIp;
    const dstIp = parsedPacket.ip.destinationIp;
    const proto = parsedPacket.transport.protocol;
    const dport = parsedPacket.transport.destinationPort;
    const sport = parsedPacket.transport.sourcePort;
    const size = parsedPacket.ip.packetSize;

    // Standard RFC-compliant format matching Sprint 1 §4.19
    const msg = `<${pri}>1 ${timeStr} campus-ap netmon - - src=${srcIp} dst=${dstIp} proto=${proto} sport=${sport} dport=${dport} size=${size} msg="${parsedPacket.rawPayload}"`;
    return {
      pri,
      timestamp: parsedPacket.timestamp,
      rawSyslog: msg,
      data: {
        eventTime: parsedPacket.timestamp,
        sourceIp: srcIp,
        destinationIp: dstIp,
        protocol: proto,
        sourcePort: sport,
        destinationPort: dport,
        packetSize: size,
        message: parsedPacket.rawPayload
      }
    };
  }

  async send(parsedPacket) {
    const event = this.format(parsedPacket);
    return new Promise((resolve, reject) => {
      const client = dgram.createSocket('udp4');
      const buffer = Buffer.from(event.rawSyslog);
      client.send(buffer, 0, buffer.length, this.port, this.host, (err) => {
        client.close();
        if (err) return reject(err);
        resolve(event);
      });
    });
  }
}

module.exports = { SyslogEmitter };
