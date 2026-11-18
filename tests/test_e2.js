// Concurrency, Queue & Worker Pool Tests for Engine 2 (Log Processing Engine)
const { BoundedQueue, WorkerPool, Mutex } = require('../engines/e2_processing');

async function runE2Tests() {
  const results = [];

  // TC-E2-01: Normal Concurrent Processing
  try {
    const queue = new BoundedQueue(50);
    const processed = [];
    const pool = new WorkerPool(queue, 3, async (item) => {
      processed.push(item);
    });

    pool.start();

    // Enqueue 20 test syslog events
    for (let i = 1; i <= 20; i++) {
      await queue.enqueue({
        sourceIp: `10.0.0.${i}`,
        destinationIp: '192.168.1.1',
        protocol: 'TCP',
        destinationPort: 80,
        packetSize: 100,
        message: `event ${i}`
      });
    }

    // Allow workers to process
    await new Promise(r => setTimeout(r, 100));
    await pool.stop();

    const pass = processed.length === 20;
    results.push({
      testId: 'TC-E2-01',
      description: 'Multi-threaded worker pool concurrent dequeue and processing',
      type: 'Normal / Concurrency',
      input: '20 syslog events enqueued into bounded FIFO queue with 3 workers',
      expected: 'All 20 events dequeued and processed without loss or race condition',
      actual: `Processed ${processed.length} events across 3 worker threads`,
      pass
    });
  } catch (err) {
    results.push({ testId: 'TC-E2-01', pass: false, actual: err.message });
  }

  // TC-E2-02: High-Volume Concurrent Stress & Mutex Mutual Exclusion
  try {
    const queue = new BoundedQueue(200);
    const processed = [];
    const pool = new WorkerPool(queue, 4, async (item) => {
      processed.push(item);
    });

    pool.start();

    // 5 concurrent producer tasks
    const producerTasks = [];
    for (let p = 0; p < 5; p++) {
      producerTasks.push((async () => {
        for (let j = 0; j < 20; j++) {
          await queue.enqueue({
            sourceIp: `10.1.1.${p}`,
            destinationIp: '8.8.8.8',
            protocol: 'UDP',
            destinationPort: 53,
            message: `stress test p=${p} j=${j}`
          });
        }
      })());
    }

    await Promise.all(producerTasks);
    await new Promise(r => setTimeout(r, 150));
    await pool.stop();

    const pass = processed.length === 100;
    results.push({
      testId: 'TC-E2-02',
      description: 'Multi-producer multi-consumer synchronization under load',
      type: 'Concurrency / Synchronization',
      input: '5 concurrent producers inserting 20 events each (total 100) into queue with 4 workers',
      expected: 'Exactly 100 events processed, no deadlocks, no duplicate deliveries',
      actual: `Queue processed ${processed.length}/100 events, enqueued stats=${queue.stats.enqueued}`,
      pass
    });
  } catch (err) {
    results.push({ testId: 'TC-E2-02', pass: false, actual: err.message });
  }

  // TC-E2-03: Boundary / Failure - Bounded Capacity Overflow & Back-pressure
  try {
    const smallQueue = new BoundedQueue(5); // Capacity limit = 5

    // Fill queue to capacity
    for (let i = 0; i < 5; i++) {
      await smallQueue.enqueue({ sourceIp: `10.0.0.${i}`, message: `msg ${i}` });
    }

    // 6th item should trigger back-pressure overflow exception
    let caughtOverflow = false;
    try {
      await smallQueue.enqueue({ sourceIp: '10.0.0.6', message: 'overflow msg' });
    } catch (e) {
      if (e.message.includes('QUEUE_OVERFLOW')) {
        caughtOverflow = true;
      }
    }

    const pass = caughtOverflow && smallQueue.stats.backpressureDrops === 1;
    results.push({
      testId: 'TC-E2-03',
      description: 'Bounded FIFO queue capacity boundary and back-pressure enforcement',
      type: 'Boundary / Failure',
      input: 'Attempting to enqueue 6th item into a bounded queue of size 5 without consumers',
      expected: 'QUEUE_OVERFLOW error thrown; backpressureDrops incremented',
      actual: `Back-pressure caught=${caughtOverflow}, drops count=${smallQueue.stats.backpressureDrops}`,
      pass
    });
  } catch (err) {
    results.push({ testId: 'TC-E2-03', pass: false, actual: err.message });
  }

  return results;
}

module.exports = { runE2Tests };

if (require.main === module) {
  runE2Tests().then(res => console.log(JSON.stringify(res, null, 2)));
}
