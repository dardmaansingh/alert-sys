# Wireless Network Traffic Monitoring and Rule-Based Alerting System

**Department of Computer Science and Engineering**  
**Team 6 — Hybrid SDLC Sprint 2 Implementation & Mandatory Partial Testing**  
- **E1**: Network Traffic Collection Engine (Vaidehi Hegde — `01FE24BCS081`)
- **E2**: Multi-Threaded Log Processing Engine (Hadiya S — `01FE24BCS256`)
- **E3**: Rule-Based Analysis & Alerting Engine (Smita — `[Smita's SRN]`)
- **E4**: Log & Alert Management Engine (Dardmaan Singh — `01FE24BCS087`)

---

## 1. Directory Structure

```text
alert-sys/
├── engines/                                 # Implemented 5th-Sem Course Concepts & Algorithms
│   ├── e1_collection/                       # Computer Networks: BPF Filter, Header Parser, UDP Syslog
│   │   ├── packet_parser.js
│   │   ├── syslog_emitter.js
│   │   └── index.js
│   ├── e2_processing/                       # Operating Systems: Bounded FIFO Queue, Mutex/Condition Variables
│   │   ├── bounded_queue.js
│   │   ├── worker_pool.js
│   │   └── index.js
│   ├── e3_detection/                        # DSA / DAA: Map(IP -> Deque), Sliding Window, Port Scan, Cooldown
│   │   ├── deque.js
│   │   ├── sliding_window.js
│   │   ├── rule_engine.js
│   │   └── index.js
│   └── e4_management/                       # DBMS: 3NF/Indexed Storage, Transactions, Alert State, PBKDF2
│       ├── log_storage.js
│       ├── alert_manager.js
│       ├── auth_security.js
│       ├── report_generator.js
│       └── index.js
├── tests/                                   # Mandatory Partial & Concurrency/Boundary Test Suites
│   ├── test_e1.js                           # E1 unit & boundary tests (4/4 passed)
│   ├── test_e2.js                           # E2 concurrency, queue, backpressure tests (3/3 passed)
│   ├── test_e3.js                           # E3 sliding window, rules, cooldown tests (5/5 passed)
│   ├── test_e4.js                           # E4 DBMS indexing, transaction, security tests (5/5 passed)
│   ├── test_e2e.js                          # Integrated pipeline on 633 campus demonstration logs (1/1 passed)
│   └── run_all.js                           # Master runner (18/18 passed)
├── models/                                  # Mongoose / MongoDB JavaScript Schemas
│   ├── Alert.js
│   ├── db.js
│   ├── index.js
│   ├── NetworkLog.js
│   ├── Report.js
│   ├── Rule.js
│   └── User.js
├── logs/                                    # Campus wireless demonstration datasets
│   ├── high_traffic_logs.csv
│   ├── dns_activity_logs.csv
│   ├── port_scan_simulation_logs.csv
│   └── README_data_provenance.txt
├── db/
│   └── schema.sql                           # 3NF Relational SQL Reference Schema
├── Sprint_2_Student_Handbook_Team6.docx     # Fully filled Sprint 2 Student Evidence Workbook (Gate 3)
├── package.json
└── Readme.md
```

---

## 2. Algorithms Implemented (5th-Semester Concepts)

| Engine | Core Technique Implemented | Academic Link | Primary File |
| :--- | :--- | :--- | :--- |
| **E1 Collection** | BPF filter evaluation; Ethernet/IP/TCP/UDP header parsing; RFC syslog serialization over UDP socket | Computer Networks | [`engines/e1_collection/packet_parser.js`](file:///d:/alert-sys/engines/e1_collection/packet_parser.js) |
| **E2 Processing** | Bounded FIFO queue with Mutex & Condition Variables (Producer-Consumer); concurrent worker thread pool; back-pressure handling | Operating Systems | [`engines/e2_processing/bounded_queue.js`](file:///d:/alert-sys/engines/e2_processing/bounded_queue.js) |
| **E3 Detection** | Map(IP → Deque\<timestamp>) sliding window counter; distinct-port map for port scans; alert cool-down flood suppression | DSA / DAA | [`engines/e3_detection/rule_engine.js`](file:///d:/alert-sys/engines/e3_detection/rule_engine.js) |
| **E4 Management** | Indexed storage (B+ tree simulation on time, IP, severity); atomic batch transactions with rollback; alert state machine (`STORED` → `VIEWED` → `CLOSED`); PBKDF2 salted password hashing & RBAC | DBMS | [`engines/e4_management/log_storage.js`](file:///d:/alert-sys/engines/e4_management/log_storage.js) |

---

## 3. Running All Tests

To execute the complete 18-case test suite covering normal, boundary, failure, concurrency, security, and the 633-event campus dataset:

```bash
npm test
# or: node tests/run_all.js
```

### Verified Test Summary
- **Total Test Cases**: 18
- **Passed**: 18
- **Failed**: 0
- **Execution Time**: ~350ms
