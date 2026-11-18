// E1: Packet Parser & BPF Filter (Computer Networks)
// Parses Ethernet -> IP -> TCP/UDP headers and applies BPF filtering

class BpfFilter {
  constructor(rules = {}) {
    this.allowedProtocols = rules.protocols ? rules.protocols.map(p => p.toUpperCase()) : null;
    this.sourceIpPrefix = rules.sourceIpPrefix || null;
    this.destinationPorts = rules.destinationPorts || null;
  }

  evaluate(packet) {
    if (!packet || !packet.ip) return false;
    if (this.allowedProtocols && !this.allowedProtocols.includes(packet.protocol)) {
      return false;
    }
    if (this.sourceIpPrefix && !packet.ip.sourceIp.startsWith(this.sourceIpPrefix)) {
      return false;
    }
    if (this.destinationPorts && !this.destinationPorts.includes(packet.transport.destinationPort)) {
      return false;
    }
    return true;
  }
}

class PacketParser {
  static parse(raw) {
    if (!raw) {
      throw new Error('MALFORMED_PACKET: Empty packet received');
    }

    if (typeof raw === 'object' && raw.sourceIp) {
      const srcPort = Number(raw.sourcePort || 0);
      const dstPort = Number(raw.destinationPort || 0);
      if (srcPort < 0 || srcPort > 65535 || dstPort < 0 || dstPort > 65535) {
        throw new Error('MALFORMED_HEADER: Invalid port range');
      }

      return {
        ethernet: {
          sourceMac: raw.sourceMac || '00:00:00:00:00:00',
          destinationMac: raw.destinationMac || '00:00:00:00:00:00',
          type: 'IPv4'
        },
        ip: {
          version: 4,
          sourceIp: raw.sourceIp,
          destinationIp: raw.destinationIp || '0.0.0.0',
          packetSize: Number(raw.packetSize || raw.bytesTransferred || 64)
        },
        transport: {
          protocol: (raw.protocol || 'TCP').toUpperCase(),
          sourcePort: srcPort,
          destinationPort: dstPort
        },
        protocol: (raw.protocol || 'TCP').toUpperCase(),
        timestamp: raw.eventTime ? new Date(raw.eventTime) : new Date(),
        rawPayload: raw.message || `DATA len=${raw.packetSize || 64}`
      };
    }

    if (Buffer.isBuffer(raw)) {
      if (raw.length < 14 + 20 + 8) {
        throw new Error('MALFORMED_PACKET: Packet length shorter than minimum headers (42 bytes)');
      }

      const srcMac = [...raw.subarray(6, 12)].map(b => b.toString(16).padStart(2, '0')).join(':');
      const dstMac = [...raw.subarray(0, 6)].map(b => b.toString(16).padStart(2, '0')).join(':');
      const etherType = raw.readUInt16BE(12);

      const ipOffset = 14;
      const verIhl = raw[ipOffset];
      const version = verIhl >> 4;
      const ihl = (verIhl & 0x0f) * 4;
      if (version !== 4) {
        throw new Error(`UNSUPPORTED_PROTOCOL: Non-IPv4 packet (version ${version})`);
      }

      const totalLength = raw.readUInt16BE(ipOffset + 2);
      const protoCode = raw[ipOffset + 9];
      const srcIp = `${raw[ipOffset + 12]}.${raw[ipOffset + 13]}.${raw[ipOffset + 14]}.${raw[ipOffset + 15]}`;
      const dstIp = `${raw[ipOffset + 16]}.${raw[ipOffset + 17]}.${raw[ipOffset + 18]}.${raw[ipOffset + 19]}`;

      const protoName = protoCode === 6 ? 'TCP' : protoCode === 17 ? 'UDP' : protoCode === 1 ? 'ICMP' : 'OTHER';

      const transOffset = ipOffset + ihl;
      const srcPort = raw.readUInt16BE(transOffset);
      const dstPort = raw.readUInt16BE(transOffset + 2);

      return {
        ethernet: { sourceMac: srcMac, destinationMac: dstMac, etherType },
        ip: { version, sourceIp: srcIp, destinationIp: dstIp, packetSize: totalLength },
        transport: { protocol: protoName, sourcePort: srcPort, destinationPort: dstPort },
        protocol: protoName,
        timestamp: new Date(),
        rawPayload: raw.subarray(transOffset + 8).toString('utf8')
      };
    }

    throw new Error('MALFORMED_PACKET: Unrecognized packet format');
  }
}

module.exports = {
  BpfFilter,
  PacketParser
};
