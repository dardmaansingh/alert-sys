// 20 Basic & Explainable Suspicious Network Activities (Team 6)
// Each activity is simple, structured, and easy to explain to any reviewer.

const SUSPICIOUS_ACTIVITIES = [
  // --- Category 1: Volume & DoS Attacks ---
  {
    id: 'ACT-01',
    code: 'HIGH_TRAFFIC_BURST',
    category: 'Volume / DoS',
    name: 'High Traffic Burst (DoS Flood)',
    severity: 'HIGH',
    explanation: 'A single device suddenly sends an abnormally large volume of packets within seconds, attempting to overwhelm the network gateway.',
    rule: {
      type: 'PACKET_COUNT_BURST',
      threshold: 15,
      windowSeconds: 10
    }
  },
  {
    id: 'ACT-02',
    code: 'ICMP_PING_FLOOD',
    category: 'Volume / DoS',
    name: 'ICMP Ping Flood',
    severity: 'MEDIUM',
    explanation: 'A client sends rapid continuous ping (ICMP) requests, consuming router bandwidth.',
    rule: {
      type: 'PROTOCOL_COUNT',
      protocol: 'ICMP',
      threshold: 10,
      windowSeconds: 10
    }
  },
  {
    id: 'ACT-03',
    code: 'TCP_SYN_FLOOD',
    category: 'Volume / DoS',
    name: 'TCP SYN Flood (Half-Open Attack)',
    severity: 'CRITICAL',
    explanation: 'An attacker initiates hundreds of TCP connections without finishing the handshake, exhausting server connection slots.',
    rule: {
      type: 'MESSAGE_PATTERN',
      pattern: /SYN_REQUEST/i,
      threshold: 10,
      windowSeconds: 10
    }
  },
  {
    id: 'ACT-04',
    code: 'UDP_BANDWIDTH_AMPLIFICATION',
    category: 'Volume / DoS',
    name: 'UDP Bandwidth Exhaustion',
    severity: 'HIGH',
    explanation: 'Unusually large UDP packets sent in quick succession, typical of UDP amplification attacks.',
    rule: {
      type: 'BYTE_VOLUME_BURST',
      protocol: 'UDP',
      minPacketSize: 1000,
      threshold: 10,
      windowSeconds: 10
    }
  },

  // --- Category 2: Reconnaissance & Port Scanning ---
  {
    id: 'ACT-05',
    code: 'VERTICAL_PORT_SCAN',
    category: 'Reconnaissance',
    name: 'Vertical Port Scan',
    severity: 'CRITICAL',
    explanation: 'One client quickly probes 5+ different ports on a single campus server looking for open doors.',
    rule: {
      type: 'DISTINCT_PORTS',
      threshold: 5,
      windowSeconds: 15
    }
  },
  {
    id: 'ACT-06',
    code: 'HORIZONTAL_HOST_SWEEP',
    category: 'Reconnaissance',
    name: 'Horizontal Subnet Sweep',
    severity: 'HIGH',
    explanation: 'An attacker tests the same port across multiple IP addresses in the subnet to see which computers are turned on.',
    rule: {
      type: 'DISTINCT_DEST_IPS',
      threshold: 4,
      windowSeconds: 15
    }
  },
  {
    id: 'ACT-07',
    code: 'DATABASE_PORT_PROBE',
    category: 'Reconnaissance',
    name: 'Database Direct Access Probe',
    severity: 'CRITICAL',
    explanation: 'A laptop on student Wi-Fi directly contacts core database ports (MySQL 3306 / Postgres 5432 / Mongo 27017).',
    rule: {
      type: 'SENSITIVE_PORT',
      ports: [3306, 5432, 27017, 1433]
    }
  },
  {
    id: 'ACT-08',
    code: 'SSH_BRUTE_FORCE_SCAN',
    category: 'Reconnaissance',
    name: 'SSH Login Brute-Force Scan',
    severity: 'HIGH',
    explanation: 'Repeated rapid connection attempts to port 22 (SSH) indicating an automated password guessing tool.',
    rule: {
      type: 'PORT_REPEAT_HIT',
      port: 22,
      threshold: 6,
      windowSeconds: 10
    }
  },
  {
    id: 'ACT-09',
    code: 'TELNET_INSECURE_PROBING',
    category: 'Reconnaissance',
    name: 'Insecure Telnet Management Probe',
    severity: 'MEDIUM',
    explanation: 'Attempting to access port 23 (Telnet), an outdated unencrypted protocol forbidden on modern networks.',
    rule: {
      type: 'SENSITIVE_PORT',
      ports: [23]
    }
  },
  {
    id: 'ACT-10',
    code: 'RDP_UNAUTHORIZED_PROBE',
    category: 'Reconnaissance',
    name: 'Remote Desktop (RDP) Probe',
    severity: 'HIGH',
    explanation: 'Unauthorized device trying to reach Windows Remote Desktop port 3389.',
    rule: {
      type: 'SENSITIVE_PORT',
      ports: [3389]
    }
  },

  // --- Category 3: Protocol & DNS Anomalies ---
  {
    id: 'ACT-11',
    code: 'HIGH_DNS_QUERY_BURST',
    category: 'DNS / Protocol',
    name: 'DNS Query Burst Anomaly',
    severity: 'MEDIUM',
    explanation: 'A client generates over 10 DNS queries within 5 seconds to port 53, indicating malware or a scanning tool.',
    rule: {
      type: 'PORT_REPEAT_HIT',
      port: 53,
      threshold: 8,
      windowSeconds: 10
    }
  },
  {
    id: 'ACT-12',
    code: 'DNS_DATA_EXFILTRATION_TUNNEL',
    category: 'DNS / Protocol',
    name: 'DNS Tunneling / Data Exfiltration',
    severity: 'CRITICAL',
    explanation: 'Suspicious long encoded subdomain queries sent to port 53 to sneak data out through DNS.',
    rule: {
      type: 'MESSAGE_PATTERN',
      pattern: /(tunnel|exfil|data64|\.base64\.)/i
    }
  },
  {
    id: 'ACT-13',
    code: 'HTTP_ADMIN_PAGE_HUNT',
    category: 'Web Anomaly',
    name: 'Admin Web Portal Hunting',
    severity: 'HIGH',
    explanation: 'Requests attempting to access web configuration portals (/admin, /wp-login, /manager/html).',
    rule: {
      type: 'MESSAGE_PATTERN',
      pattern: /(\/admin|\/wp-login|\/phpmyadmin|\/shell\.php)/i
    }
  },
  {
    id: 'ACT-14',
    code: 'INSECURE_FTP_ACCESS',
    category: 'Protocol Anomaly',
    name: 'Unencrypted FTP Transmission',
    severity: 'LOW',
    explanation: 'Legacy unencrypted FTP (port 21) connection attempt where passwords are sent in clear text.',
    rule: {
      type: 'SENSITIVE_PORT',
      ports: [21]
    }
  },
  {
    id: 'ACT-15',
    code: 'OFF_HOURS_TRAFFIC_BURST',
    category: 'Policy Anomaly',
    name: 'Off-Hours Suspicious Activity (Late Night)',
    severity: 'MEDIUM',
    explanation: 'Heavy outbound transmission occurring during restricted hours (e.g., 3:00 AM) from an academic lab.',
    rule: {
      type: 'MESSAGE_PATTERN',
      pattern: /OFF_HOURS/i
    }
  },

  // --- Category 4: Wireless & 802.11 Wi-Fi Anomalies ---
  {
    id: 'ACT-16',
    code: 'ROGUE_ACCESS_POINT',
    category: 'Wireless 802.11',
    name: 'Rogue Access Point Detected',
    severity: 'CRITICAL',
    explanation: 'A rogue device advertising an unauthorized SSID (e.g. "Free-Campus-WiFi-Hack" or fake twin AP).',
    rule: {
      type: 'MESSAGE_PATTERN',
      pattern: /(Free-.*WiFi|FakeAP|EvilTwin|RogueAP)/i
    }
  },
  {
    id: 'ACT-17',
    code: 'DEAUTH_DISCONNECT_FLOOD',
    category: 'Wireless 802.11',
    name: '802.11 Deauthentication Flood Attack',
    severity: 'CRITICAL',
    explanation: 'Attacker floods Wi-Fi Deauthentication frames to force students to disconnect from campus APs.',
    rule: {
      type: 'MESSAGE_PATTERN',
      pattern: /(Deauth|Disassociation)/i,
      threshold: 5,
      windowSeconds: 10
    }
  },
  {
    id: 'ACT-18',
    code: 'MAC_SPOOFING_ANOMALY',
    category: 'Wireless 802.11',
    name: 'Client MAC Address Spoofing',
    severity: 'HIGH',
    explanation: 'A physical device changes its MAC address rapidly or impersonates a campus gateway router MAC.',
    rule: {
      type: 'MESSAGE_PATTERN',
      pattern: /MAC_SPOOF/i
    }
  },
  {
    id: 'ACT-19',
    code: 'PERIMETER_WEAK_SIGNAL_ATTACK',
    category: 'Wireless 802.11',
    name: 'Perimeter Boundary Weak-Signal Intrusion',
    severity: 'MEDIUM',
    explanation: 'Heavy scan attempts received with very weak signal strength (RSSI < -85 dBm), indicating someone outside campus grounds.',
    rule: {
      type: 'MESSAGE_PATTERN',
      pattern: /RSSI_WEAK/i
    }
  },
  {
    id: 'ACT-20',
    code: 'AUTH_FAILURE_FLOOD',
    category: 'Wireless 802.11',
    name: 'WPA2/WPA3 Association Attack Flood',
    severity: 'HIGH',
    explanation: 'Rapid burst of 802.11 Authentication/Association failures, characteristic of a WPA handshake cracking attempt.',
    rule: {
      type: 'MESSAGE_PATTERN',
      pattern: /AUTH_FAILURE/i,
      threshold: 5,
      windowSeconds: 10
    }
  }
];

class SuspiciousActivityDetector {
  constructor() {
    this.history = new Map(); // ip -> array of events
  }

  evaluate(log) {
    const alerts = [];
    const ip = log.sourceIp;
    const destPort = Number(log.destinationPort || 0);
    const proto = (log.protocol || 'TCP').toUpperCase();
    const msg = log.message || '';
    const now = log.eventTime ? new Date(log.eventTime).getTime() : Date.now();

    // Maintain recent history for this IP
    if (!this.history.has(ip)) {
      this.history.set(ip, []);
    }
    const ipEvents = this.history.get(ip);
    ipEvents.push({ time: now, port: destPort, proto, msg, dstIp: log.destinationIp });

    // Keep events from last 30 seconds
    const cutoff = now - 30000;
    while (ipEvents.length > 0 && ipEvents[0].time < cutoff) {
      ipEvents.shift();
    }

    // Check against all 20 rules
    for (const act of SUSPICIOUS_ACTIVITIES) {
      const rule = act.rule;
      let matched = false;
      let detail = '';

      switch (rule.type) {
        case 'PACKET_COUNT_BURST': {
          const count = ipEvents.filter(e => e.time >= now - (rule.windowSeconds * 1000)).length;
          if (count >= rule.threshold) {
            matched = true;
            detail = `${count} packets in ${rule.windowSeconds}s (threshold: ${rule.threshold})`;
          }
          break;
        }

        case 'PROTOCOL_COUNT': {
          const count = ipEvents.filter(e => e.proto === rule.protocol && e.time >= now - (rule.windowSeconds * 1000)).length;
          if (count >= rule.threshold) {
            matched = true;
            detail = `${count} ${rule.protocol} packets in ${rule.windowSeconds}s (threshold: ${rule.threshold})`;
          }
          break;
        }

        case 'BYTE_VOLUME_BURST': {
          const highBytes = ipEvents.filter(e => e.proto === rule.protocol && (log.packetSize || 0) >= rule.minPacketSize).length;
          if (highBytes >= rule.threshold) {
            matched = true;
            detail = `${highBytes} large UDP packets >= ${rule.minPacketSize} bytes`;
          }
          break;
        }

        case 'DISTINCT_PORTS': {
          const windowEvents = ipEvents.filter(e => e.time >= now - (rule.windowSeconds * 1000));
          const distinctPorts = new Set(windowEvents.map(e => e.port));
          if (distinctPorts.size >= rule.threshold) {
            matched = true;
            detail = `Scanned ${distinctPorts.size} distinct ports: [${[...distinctPorts].join(', ')}]`;
          }
          break;
        }

        case 'DISTINCT_DEST_IPS': {
          const windowEvents = ipEvents.filter(e => e.time >= now - (rule.windowSeconds * 1000));
          const distinctIps = new Set(windowEvents.map(e => e.dstIp));
          if (distinctIps.size >= rule.threshold) {
            matched = true;
            detail = `Probed ${distinctIps.size} different host IPs across the subnet`;
          }
          break;
        }

        case 'SENSITIVE_PORT': {
          if (rule.ports.includes(destPort)) {
            matched = true;
            detail = `Targeted restricted port ${destPort}`;
          }
          break;
        }

        case 'PORT_REPEAT_HIT': {
          const count = ipEvents.filter(e => e.port === rule.port && e.time >= now - (rule.windowSeconds * 1000)).length;
          if (count >= rule.threshold) {
            matched = true;
            detail = `${count} requests targeted port ${rule.port} in ${rule.windowSeconds}s`;
          }
          break;
        }

        case 'MESSAGE_PATTERN': {
          if (rule.pattern.test(msg)) {
            if (rule.threshold) {
              const count = ipEvents.filter(e => rule.pattern.test(e.msg)).length;
              if (count >= rule.threshold) {
                matched = true;
                detail = `Pattern "${rule.pattern.source}" triggered ${count} times`;
              }
            } else {
              matched = true;
              detail = `Pattern matched: ${msg}`;
            }
          }
          break;
        }
      }

      if (matched) {
        alerts.push({
          activityId: act.id,
          code: act.code,
          name: act.name,
          category: act.category,
          severity: act.severity,
          sourceIp: ip,
          explanation: act.explanation,
          detail,
          timestamp: new Date(now)
        });
      }
    }

    return alerts;
  }
}

module.exports = {
  SUSPICIOUS_ACTIVITIES,
  SuspiciousActivityDetector
};
