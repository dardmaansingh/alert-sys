const { Deque } = require('./deque');
const { SlidingWindowManager } = require('./sliding_window');
const { RuleEngine } = require('./rule_engine');
const { SUSPICIOUS_ACTIVITIES, SuspiciousActivityDetector } = require('./suspicious_activities');

module.exports = {
  Deque,
  SlidingWindowManager,
  RuleEngine,
  SUSPICIOUS_ACTIVITIES,
  SuspiciousActivityDetector
};
