'use client';
import { useState, useRef, useEffect } from 'react';
import { gsap } from 'gsap';
import styles from '../styles/components/SuspiciousGrid.module.css';

const ACTIVITIES = [
  { id: 'ACT-01', code: 'HIGH_TRAFFIC_BURST', category: 'Volume / DoS', name: 'High Traffic Burst (DoS Flood)', severity: 'HIGH', explanation: 'A single device suddenly sends an abnormally large volume of packets within seconds, attempting to overwhelm the network gateway.', rule: 'PACKET_COUNT_BURST >= 15 in 10s' },
  { id: 'ACT-02', code: 'ICMP_PING_FLOOD', category: 'Volume / DoS', name: 'ICMP Ping Flood', severity: 'MEDIUM', explanation: 'A client sends rapid continuous ping (ICMP) requests, consuming router bandwidth.', rule: 'ICMP count >= 10 in 10s' },
  { id: 'ACT-03', code: 'TCP_SYN_FLOOD', category: 'Volume / DoS', name: 'TCP SYN Flood (Half-Open Attack)', severity: 'CRITICAL', explanation: 'An attacker initiates hundreds of TCP connections without finishing the handshake, exhausting server connection slots.', rule: 'SYN_REQUEST >= 10 in 10s' },
  { id: 'ACT-04', code: 'UDP_BANDWIDTH_AMPLIFICATION', category: 'Volume / DoS', name: 'UDP Bandwidth Exhaustion', severity: 'HIGH', explanation: 'Unusually large UDP packets sent in quick succession, typical of UDP amplification attacks.', rule: 'UDP >= 1000 bytes x10 in 10s' },
  { id: 'ACT-05', code: 'VERTICAL_PORT_SCAN', category: 'Reconnaissance', name: 'Vertical Port Scan', severity: 'CRITICAL', explanation: 'One client quickly probes 5+ different ports on a single campus server looking for open doors.', rule: 'DISTINCT_PORTS >= 5 in 15s' },
  { id: 'ACT-06', code: 'HORIZONTAL_HOST_SWEEP', category: 'Reconnaissance', name: 'Horizontal Subnet Sweep', severity: 'HIGH', explanation: 'An attacker tests the same port across multiple IP addresses in the subnet to see which computers are turned on.', rule: 'DISTINCT_DEST_IPS >= 4 in 15s' },
  { id: 'ACT-07', code: 'DATABASE_PORT_PROBE', category: 'Reconnaissance', name: 'Database Direct Access Probe', severity: 'CRITICAL', explanation: 'A laptop on student Wi-Fi directly contacts core database ports (MySQL 3306 / Postgres 5432 / Mongo 27017).', rule: 'PORT in [3306, 5432, 27017, 1433]' },
  { id: 'ACT-08', code: 'SSH_BRUTE_FORCE_SCAN', category: 'Reconnaissance', name: 'SSH Login Brute-Force Scan', severity: 'HIGH', explanation: 'Repeated rapid connection attempts to port 22 (SSH) indicating an automated password guessing tool.', rule: 'PORT 22 >= 6 hits in 10s' },
  { id: 'ACT-09', code: 'TELNET_INSECURE_PROBING', category: 'Reconnaissance', name: 'Insecure Telnet Management Probe', severity: 'MEDIUM', explanation: 'Attempting to access port 23 (Telnet), an outdated unencrypted protocol forbidden on modern networks.', rule: 'PORT == 23' },
  { id: 'ACT-10', code: 'RDP_UNAUTHORIZED_PROBE', category: 'Reconnaissance', name: 'Remote Desktop (RDP) Probe', severity: 'HIGH', explanation: 'Unauthorized device trying to reach Windows Remote Desktop port 3389.', rule: 'PORT == 3389' },
  { id: 'ACT-11', code: 'HIGH_DNS_QUERY_BURST', category: 'DNS / Protocol', name: 'DNS Query Burst Anomaly', severity: 'MEDIUM', explanation: 'A client generates over 10 DNS queries within 5 seconds to port 53, indicating malware or a scanning tool.', rule: 'PORT 53 >= 8 hits in 10s' },
  { id: 'ACT-12', code: 'DNS_DATA_EXFILTRATION_TUNNEL', category: 'DNS / Protocol', name: 'DNS Tunneling / Data Exfiltration', severity: 'CRITICAL', explanation: 'Suspicious long encoded subdomain queries sent to port 53 to sneak data out through DNS.', rule: 'PATTERN /(tunnel|exfil|data64)/i' },
  { id: 'ACT-13', code: 'HTTP_ADMIN_PAGE_HUNT', category: 'Web Anomaly', name: 'Admin Web Portal Hunting', severity: 'HIGH', explanation: 'Requests attempting to access web configuration portals (/admin, /wp-login, /manager/html).', rule: 'PATTERN /(/admin|/wp-login|/phpmyadmin)/i' },
  { id: 'ACT-14', code: 'INSECURE_FTP_ACCESS', category: 'Protocol Anomaly', name: 'Unencrypted FTP Transmission', severity: 'LOW', explanation: 'Legacy unencrypted FTP (port 21) connection attempt where passwords are sent in clear text.', rule: 'PORT == 21' },
  { id: 'ACT-15', code: 'OFF_HOURS_TRAFFIC_BURST', category: 'Policy Anomaly', name: 'Off-Hours Suspicious Activity', severity: 'MEDIUM', explanation: 'Heavy outbound transmission occurring during restricted hours (e.g., 3:00 AM) from an academic lab.', rule: 'PATTERN /OFF_HOURS/i' },
  { id: 'ACT-16', code: 'ROGUE_ACCESS_POINT', category: 'Wireless 802.11', name: 'Rogue Access Point Detected', severity: 'CRITICAL', explanation: 'A rogue device advertising an unauthorized SSID (e.g. "Free-Campus-WiFi-Hack" or fake twin AP).', rule: 'PATTERN /(Free-.*WiFi|FakeAP|EvilTwin|RogueAP)/i' },
  { id: 'ACT-17', code: 'DEAUTH_DISCONNECT_FLOOD', category: 'Wireless 802.11', name: '802.11 Deauthentication Flood', severity: 'CRITICAL', explanation: 'Attacker floods Wi-Fi Deauthentication frames to force students to disconnect from campus APs.', rule: 'PATTERN /(Deauth|Disassociation)/i x5 in 10s' },
  { id: 'ACT-18', code: 'MAC_SPOOFING_ANOMALY', category: 'Wireless 802.11', name: 'Client MAC Address Spoofing', severity: 'HIGH', explanation: 'A physical device changes its MAC address rapidly or impersonates a campus gateway router MAC.', rule: 'PATTERN /MAC_SPOOF/i' },
  { id: 'ACT-19', code: 'PERIMETER_WEAK_SIGNAL_ATTACK', category: 'Wireless 802.11', name: 'Perimeter Weak-Signal Intrusion', severity: 'MEDIUM', explanation: 'Heavy scan attempts received with very weak signal strength (RSSI < -85 dBm), indicating someone outside campus grounds.', rule: 'PATTERN /RSSI_WEAK/i' },
  { id: 'ACT-20', code: 'AUTH_FAILURE_FLOOD', category: 'Wireless 802.11', name: 'WPA2/WPA3 Association Flood', severity: 'HIGH', explanation: 'Rapid burst of 802.11 Authentication/Association failures, characteristic of a WPA handshake cracking attempt.', rule: 'PATTERN /AUTH_FAILURE/i x5 in 10s' },
];

const CATEGORIES = ['All', 'Volume / DoS', 'Reconnaissance', 'DNS / Protocol', 'Web Anomaly', 'Protocol Anomaly', 'Policy Anomaly', 'Wireless 802.11'];

function ActivityCard({ act }) {
  const [open, setOpen] = useState(false);
  const bodyRef = useRef(null);

  useEffect(() => {
    const el = bodyRef.current;
    if (!el) return;
    if (open) {
      gsap.fromTo(el, { height: 0, opacity: 0 }, { height: 'auto', opacity: 1, duration: 0.28, ease: 'power2.out' });
    } else {
      gsap.to(el, { height: 0, opacity: 0, duration: 0.22, ease: 'power2.in' });
    }
  }, [open]);

  const sevCls = `sev_${act.severity.toLowerCase()}`;

  return (
    <div
      className={`${styles.card} ${open ? styles.cardOpen : ''}`}
      onClick={() => setOpen(o => !o)}
      role="button"
      tabIndex={0}
      onKeyDown={e => (e.key === 'Enter' || e.key === ' ') && setOpen(o => !o)}
    >
      <div className={styles.cardTop}>
        <span className={styles.idBadge}>{act.id}</span>
        <span className={`${styles.sevBadge} ${styles[sevCls]}`}>{act.severity}</span>
      </div>
      <div className={styles.cardName}>{act.name}</div>
      <div className={styles.cardMeta}>
        <span className={styles.catTag}>{act.category}</span>
        <span className={styles.expandHint}>{open ? '−' : '+'}</span>
      </div>
      <div ref={bodyRef} className={styles.cardBody} style={{ height: 0, opacity: 0, overflow: 'hidden' }}>
        <p className={styles.explanation}>{act.explanation}</p>
        <div className={styles.ruleBox}>
          <span className={styles.ruleLabel}>RULE</span>
          <code className={styles.ruleCode}>{act.rule}</code>
        </div>
      </div>
    </div>
  );
}

export default function SuspiciousGrid() {
  const [activeCat, setActiveCat] = useState('All');

  const visible = activeCat === 'All'
    ? ACTIVITIES
    : ACTIVITIES.filter(a => a.category === activeCat);

  return (
    <section className={`${styles.section} suspicious-grid-section`}>
      <div className={styles.header}>
        <div className={styles.titleRow}>
          <span className={styles.accentDot} />
          <h2 className={styles.title}>E3 Detection Signature Catalog</h2>
          <span className={styles.count}>{visible.length} / {ACTIVITIES.length} rules active</span>
        </div>
        <div className={styles.filters}>
          {CATEGORIES.map(cat => (
            <button
              key={cat}
              className={`${styles.filterBtn} ${activeCat === cat ? styles.filterActive : ''}`}
              onClick={() => setActiveCat(cat)}
            >
              {cat}
            </button>
          ))}
        </div>
      </div>

      <div className={styles.grid}>
        {visible.map(act => (
          <ActivityCard key={act.id} act={act} />
        ))}
      </div>
    </section>
  );
}
