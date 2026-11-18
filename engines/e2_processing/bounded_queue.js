// E2: Bounded FIFO Queue with Mutex & Condition Variable Emulation (Operating Systems)
// Implements classic Producer-Consumer pattern with back-pressure handling

class Mutex {
  constructor() {
    this._locked = false;
    this._waiting = [];
  }

  async acquire() {
    if (!this._locked) {
      this._locked = true;
      return () => this.release();
    }
    return new Promise(resolve => {
      this._waiting.push(resolve);
    }).then(() => () => this.release());
  }

  release() {
    if (this._waiting.length > 0) {
      const next = this._waiting.shift();
      next();
    } else {
      this._locked = false;
    }
  }
}

class ConditionVariable {
  constructor() {
    this._waiters = [];
  }

  async wait(mutexRelease) {
    return new Promise(resolve => {
      this._waiters.push(resolve);
      mutexRelease();
    });
  }

  signal() {
    if (this._waiters.length > 0) {
      const wake = this._waiters.shift();
      wake();
    }
  }

  broadcast() {
    while (this._waiters.length > 0) {
      this._waiters.shift()();
    }
  }
}

class BoundedQueue {
  constructor(capacity = 50) {
    this.capacity = capacity;
    this.queue = [];
    this.mutex = new Mutex();
    this.notEmpty = new ConditionVariable();
    this.notFull = new ConditionVariable();
    this.stats = {
      enqueued: 0,
      dequeued: 0,
      backpressureDrops: 0
    };
    this.closed = false;
  }

  async enqueue(item, timeoutMs = 1000) {
    const unlock = await this.mutex.acquire();
    try {
      if (this.closed) {
        throw new Error('QUEUE_CLOSED: Cannot enqueue into closed queue');
      }

      // Check boundary capacity (Backpressure)
      if (this.queue.length >= this.capacity) {
        this.stats.backpressureDrops++;
        // Non-blocking back-pressure signal or timeout
        throw new Error(`QUEUE_OVERFLOW: Queue reached bounded capacity (${this.capacity})`);
      }

      this.queue.push(item);
      this.stats.enqueued++;
      this.notEmpty.signal();
      return true;
    } finally {
      unlock();
    }
  }

  async dequeue() {
    while (true) {
      const unlock = await this.mutex.acquire();
      if (this.queue.length > 0) {
        const item = this.queue.shift();
        this.stats.dequeued++;
        this.notFull.signal();
        unlock();
        return item;
      }

      if (this.closed) {
        unlock();
        return null; // Signals worker to terminate
      }

      // Wait until an item is available
      await this.notEmpty.wait(unlock);
    }
  }

  size() {
    return this.queue.length;
  }

  close() {
    this.closed = true;
    this.notEmpty.broadcast();
    this.notFull.broadcast();
  }
}

module.exports = {
  Mutex,
  ConditionVariable,
  BoundedQueue
};
