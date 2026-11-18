// Unit & Boundary Tests for Engine 1 (Traffic Collection)
const { PacketParser, BpfFilter, SyslogEmitter } = require('../engines/e1_collection');

function runE1Tests() {
  const results = [];

  // TC-E1-01: Normal packet parse and BPF filter accept
  try {
    const rawSample = {
      sourceIp: '10.12.4.143',
      destinationIp: '198.51.100.53',
      sourcePort: 59876,
      destinationPort: 8443,
      protocol: 'TCP',
      packetSize: 1500,
      message: 'Campus wireless client HTTPS transmission'
    };
    const parsed = PacketParser.parse(rawSample);
    const filter = new BpfFilter({ protocols: ['TCP', 'UDP'] });
    const accepted = filter.evaluate(parsed);

    const pass = accepted && parsed.transport.destinationPort === 8443;
    results.push({
      testId: 'TC-E1-01',
      description: 'Normal packet header parsing and BPF filter evaluation',
      type: 'Normal',
      input: 'Valid TCP packet (10.12.4.143:59876 -> 198.51.100.53:8443)',
      expected: 'Parsed Ethernet/IP/TCP headers and BPF filter accepts packet',
      actual: `Parsed protocol=${parsed.protocol}, dport=${parsed.transport.destinationPort}, BPF accepted=${accepted}`,
      pass
    });
  } catch (err) {
    results.push({ testId: 'TC-E1-01', pass: false, actual: err.message });
  }

  // TC-E1-02: Boundary - Invalid port number in header
  try {
    const invalidSample = {
      sourceIp: '10.12.4.143',
      destinationIp: '198.51.100.53',
      sourcePort: 70000, // Invalid port > 65535
      destinationPort: 80,
      protocol: 'TCP'
    };
    PacketParser.parse(invalidSample);
    results.push({
      testId: 'TC-E1-02',
      pass: false,
      actual: 'Failed to throw error for invalid port'
    });
  } catch (err) {
    const pass = err.message.includes('MALFORMED_HEADER');
    results.push({
      testId: 'TC-E1-02',
      description: 'Boundary validation of packet header port range',
      type: 'Boundary',
      input: 'Packet with invalid source port 70000',
      expected: 'Rejection with MALFORMED_HEADER error',
      actual: `Caught expected error: ${err.message}`,
      pass
    });
  }

  // TC-E1-03: Filter rejection - BPF filter drops non-matching protocol/subnet
  try {
    const sample = {
      sourceIp: '172.16.1.5',
      destinationIp: '8.8.8.8',
      sourcePort: 12345,
      destinationPort: 80,
      protocol: 'ICMP'
    };
    const parsed = PacketParser.parse(sample);
    const filter = new BpfFilter({ sourceIpPrefix: '10.', protocols: ['TCP', 'UDP'] });
    const accepted = filter.evaluate(parsed);

    const pass = accepted === false;
    results.push({
      testId: 'TC-E1-03',
      description: 'BPF filter drops packet outside monitored IP prefix / protocol',
      type: 'Filter / Drop',
      input: 'ICMP packet from 172.16.1.5 (monitored prefix is 10.)',
      expected: 'BPF filter returns false (packet dropped early)',
      actual: `BPF evaluation returned accepted=${accepted}`,
      pass
    });
  } catch (err) {
    results.push({ testId: 'TC-E1-03', pass: false, actual: err.message });
  }

  // TC-E1-04: Syslog event formatting
  try {
    const parsed = PacketParser.parse({
      sourceIp: '10.3.4.47',
      destinationIp: '192.0.2.53',
      sourcePort: 51162,
      destinationPort: 53,
      protocol: 'UDP',
      packetSize: 363,
      message: 'DNS query www.google.com'
    });
    const emitter = new SyslogEmitter();
    const formatted = emitter.format(parsed);

    const pass = formatted.rawSyslog.includes('src=10.3.4.47') && formatted.rawSyslog.includes('dport=53');
    results.push({
      testId: 'TC-E1-04',
      description: 'Syslog RFC-compliant message serialization',
      type: 'Formatting / Syslog',
      input: 'Parsed DNS query packet',
      expected: 'Syslog message containing src, dst, proto, sport, dport, size',
      actual: `Formatted message: ${formatted.rawSyslog.slice(0, 70)}...`,
      pass
    });
  } catch (err) {
    results.push({ testId: 'TC-E1-04', pass: false, actual: err.message });
  }

  return results;
}

module.exports = { runE1Tests };

if (require.main === module) {
  console.log(JSON.stringify(runE1Tests(), null, 2));
}
