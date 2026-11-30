package wss

import (
	"sync"
	"time"
)

// connLimiter 是每连接的极简令牌桶（p2p_signal 专用）。
// 直连信令量级极小（一次配对交互 2-4 条），限流只防滥用不防正常使用。
type connLimiter struct {
	mu      sync.Mutex
	tokens  int
	last    time.Time
	cap     int
	refill  time.Duration
}

func newConnLimiter(capacity int, refill time.Duration) *connLimiter {
	return &connLimiter{tokens: capacity, last: time.Time{}, cap: capacity, refill: refill}
}

// allow 消费一个令牌；不足时按流逝时间补充后重试一次。
func (l *connLimiter) allow(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.last.IsZero() {
		l.last = now
	}
	elapsed := now.Sub(l.last)
	if elapsed >= l.refill {
		l.tokens = l.cap
		l.last = now
	}
	if l.tokens <= 0 {
		return false
	}
	l.tokens--
	return true
}
