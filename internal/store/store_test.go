package store

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/devpilot-app/apns/internal/pairing"
	"github.com/devpilot-app/apns/pkg/wire"
)

func newStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "relay.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

var testNow int64 = 1_760_000_000

func seedPairing(t *testing.T, s *Store, code, daemonID string) string {
	t.Helper()
	secret := "0123456789abcdef0123456789abcdef"
	hash := pairing.SecretHash(secret)
	if err := s.RegisterPairingSession(PairingSession{
		CodeHash: pairing.CodeHash(code), DaemonID: daemonID, DaemonName: "mac",
		CredHash: hash, ExpiresAt: testNow + 900, CreatedAt: testNow,
	}); err != nil {
		t.Fatal(err)
	}
	return pairing.DaemonCredential(daemonID, secret)
}

func pairDevice(t *testing.T, s *Store, code string) (Daemon, Device) {
	return pairDeviceTier(t, s, code, TierFree)
}

func pairDeviceTier(t *testing.T, s *Store, code string, tier Tier) (Daemon, Device) {
	t.Helper()
	secret, err := pairing.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	d := Device{ID: pairing.NewDeviceID(), CredHash: pairing.SecretHash(secret), Name: "iPhone"}
	daemon, device, _, err := s.Pair(pairing.CodeHash(code), d, tier, testNow, false)
	if err != nil {
		t.Fatal(err)
	}
	return daemon, device
}

// TestPairCarriesHostHints 配对会话携带的主机线索在兑换时被带出——配对码在
// Pair 里一次性焚毁,线索只能在同一事务里带出来。旧会话(无线索)解出 nil。
// 线索挂在会话而非 Daemon 记录上:后者长存且会进 admin 全库快照。
func TestPairCarriesHostHints(t *testing.T) {
	s := newStore(t)
	secret := "0123456789abcdef0123456789abcdef"
	hash := pairing.SecretHash(secret)
	hints := PairingHostHints{
		HostIP: "172.31.42.119", PublicIP: "52.95.10.7",
		Hostname: "ip-172-31-42-119", User: "ubuntu",
	}
	if err := s.RegisterPairingSession(PairingSession{
		CodeHash: pairing.CodeHash("ABCDEFGHIJKLMNOPQRSTUVWXYZ"), DaemonID: "dd_cloud",
		DaemonName: "ip-172-31-42-119", CredHash: hash, ExpiresAt: testNow + 900,
		CreatedAt: testNow, HostHints: &hints,
	}); err != nil {
		t.Fatal(err)
	}
	dev := Device{ID: "dv_1", CredHash: "h", Name: "iPhone"}
	_, _, got, err := s.Pair(pairing.CodeHash("ABCDEFGHIJKLMNOPQRSTUVWXYZ"), dev, TierFree, testNow, false)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || *got != hints {
		t.Fatalf("兑换应带出主机线索,得到 %+v", got)
	}

	// 线索不落进 Daemon 记录(不留长存副本)。
	d, err := s.Daemon("dd_cloud")
	if err != nil {
		t.Fatal(err)
	}
	if d.Name != "ip-172-31-42-119" || d.ID != "dd_cloud" {
		t.Fatalf("Daemon 记录既有字段受影响: %+v", d)
	}

	// 旧 hook 的会话(无线索)→ nil。
	seedPairing(t, s, "ABCDEFGHIJKLMNOPQRSTUV", "dd_legacy")
	_, _, legacy, err := s.Pair(pairing.CodeHash("ABCDEFGHIJKLMNOPQRSTUV"),
		Device{ID: "dv_2", CredHash: "h"}, TierFree, testNow, false)
	if err != nil {
		t.Fatal(err)
	}
	if legacy != nil {
		t.Fatalf("无线索的旧会话应解出 nil,得到 %+v", legacy)
	}
}

// TestPairingSessionLegacyJSONDecodes 存量 bbolt 里的旧会话没有 host_hints 键,
// 解码后必须是 nil 指针(不是空结构体)——handlePair 据此决定整组键不发。
func TestPairingSessionLegacyJSONDecodes(t *testing.T) {
	var ps PairingSession
	if err := json.Unmarshal([]byte(`{"code_hash":"x","daemon_id":"dd_1","daemon_name":"mac",`+
		`"cred_hash":"h","expires_at":1,"created_at":1}`), &ps); err != nil {
		t.Fatal(err)
	}
	if ps.HostHints != nil {
		t.Fatalf("旧会话应解出 nil,得到 %+v", ps.HostHints)
	}
	// 无线索的会话序列化时不落 host_hints 键(omitempty 对结构体值无效,故用指针)。
	raw, err := json.Marshal(PairingSession{CodeHash: "x", DaemonID: "dd_1"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "host_hints") {
		t.Fatalf("无线索会话不应序列化出 host_hints: %s", raw)
	}
}

func TestPairingFlow(t *testing.T) {
	s := newStore(t)
	code := "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	cred := seedPairing(t, s, code, "dd_0123456789abcdef0123456789abcdef")

	daemon, device := pairDevice(t, s, code)
	if daemon.ID != "dd_0123456789abcdef0123456789abcdef" || daemon.Name != "mac" {
		t.Fatalf("daemon = %+v", daemon)
	}
	credID, credSecret, ok := pairing.ParseCredential(cred, pairing.DaemonPrefix, pairing.DaemonIDPrefix)
	if !ok {
		t.Fatalf("cannot parse test credential: %s", cred)
	}
	if _, ok := s.VerifyDaemon(credID, credSecret); !ok {
		t.Fatal("daemon credential verification failed")
	}
	if _, ok := s.VerifyDevice(device.ID, "wrongwrongwrongwrongwrongwrongwrong"); ok {
		t.Fatal("wrong device secret should not pass")
	}

	// 配对码一次性。
	if _, _, _, err := s.Pair(pairing.CodeHash(code), device, TierFree, testNow, false); err != ErrCodeInvalid {
		t.Fatalf("reused pairing code err = %v", err)
	}
}

func TestPairingExpired(t *testing.T) {
	s := newStore(t)
	code := "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	seedPairing(t, s, code, "dd_0123456789abcdef0123456789abcdef")
	if _, _, _, err := s.Pair(pairing.CodeHash(code), Device{ID: "dv_x", CredHash: "h"}, TierFree, testNow+901, false); err != ErrCodeExpired {
		t.Fatalf("err = %v", err)
	}
}

func TestPairReplacesOldDevice(t *testing.T) {
	s := newStore(t)
	daemonID := "dd_0123456789abcdef0123456789abcdef"
	seedPairing(t, s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ", daemonID)
	_, first := pairDevice(t, s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ")

	// 旧设备的 LA token 也必须在重配对时级联清除。
	if err := s.PutLAToken(LAToken{DeviceID: first.ID, DaemonID: daemonID,
		SessionID: "sess_1", PushToken: "tok", UpdatedAt: testNow}); err != nil {
		t.Fatal(err)
	}

	seedPairing(t, s, "ZZZZZZZZZZZZZZZZZZZZZZZZZZ", daemonID)
	_, second := pairDevice(t, s, "ZZZZZZZZZZZZZZZZZZZZZZZZZZ")

	if _, err := s.Device(first.ID); err != ErrNotFound {
		t.Fatalf("old device not deleted: %v", err)
	}
	if toks, err := s.LATokensForDaemon(daemonID); err != nil || len(toks) != 0 {
		t.Fatalf("old device LA tokens should be cascade-cleared: %+v err=%v", toks, err)
	}
	devices, err := s.DevicesForDaemon(daemonID)
	if err != nil || len(devices) != 1 || devices[0].ID != second.ID {
		t.Fatalf("devices = %+v err=%v", devices, err)
	}
}

func approvalEvent(id, approvalID string) wire.Envelope {
	return wire.Envelope{
		V: wire.Version, Kind: wire.KindEvent, MsgID: "m_" + id, EventID: id,
		ApprovalID: approvalID, Type: wire.EventApprovalRequired, Agent: wire.AgentClaude,
		DaemonID: "dd_0123456789abcdef0123456789abcdef", SessionID: "sess_1",
		Payload: wire.Payload{ToolName: "Bash"}, TS: testNow,
	}
}

func TestInboxSeqAndDedup(t *testing.T) {
	s := newStore(t)
	daemonID := "dd_0123456789abcdef0123456789abcdef"
	seedPairing(t, s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ", daemonID)

	env := approvalEvent("ev_1", "apv_1")
	first, dup, err := s.AppendInbox(daemonID, env, testNow)
	if err != nil || dup || first.Seq != 1 {
		t.Fatalf("first seq=%d dup=%v err=%v", first.Seq, dup, err)
	}
	again, dup, err := s.AppendInbox(daemonID, env, testNow)
	if err != nil || !dup || again.Seq != 1 {
		t.Fatalf("again seq=%d dup=%v err=%v", again.Seq, dup, err)
	}

	second, dup, err := s.AppendInbox(daemonID, approvalEvent("ev_2", "apv_2"), testNow)
	if err != nil || dup || second.Seq != 2 {
		t.Fatalf("second seq=%d dup=%v err=%v", second.Seq, dup, err)
	}

	events, next, err := s.InboxSince(daemonID, 0, 0, 1)
	// 最新窗口语义：limit 截断回最新 1 条（seq 2），next = 窗口内最新 seq
	if err != nil || len(events) != 1 || events[0].Seq != 2 || next != 2 {
		t.Fatalf("tail window events=%+v next=%d err=%v", events, next, err)
	}
	// 游标推进后 = 全新事件为空，next 归零
	events, next, err = s.InboxSince(daemonID, next, 0, 10)
	if err != nil || len(events) != 0 || next != 0 {
		t.Fatalf("page 2 events=%+v next=%d err=%v", events, next, err)
	}
}

// 最新窗口回归（2026-11-03）：离线积压超 limit 时回放最新的 limit 条且窗口
// 内升序，游标推进单调向前——旧实现每次回最早 limit 条，后台期新事件永远
// 进不了对账窗（真机实锤「能收横幅但收件箱没行」）。
func TestInboxSinceTailWindow(t *testing.T) {
	s := newStore(t)
	daemonID := "dd_0123456789abcdef0123456789abcdef"
	seedPairing(t, s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ", daemonID)

	for i := 1; i <= 5; i++ {
		if _, _, err := s.AppendInbox(daemonID, approvalEvent(fmt.Sprintf("ev_%d", i), fmt.Sprintf("apv_%d", i)), testNow); err != nil {
			t.Fatal(err)
		}
	}

	events, next, err := s.InboxSince(daemonID, 0, 0, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].Seq != 4 || events[1].Seq != 5 {
		t.Fatalf("tail = seq 4,5, got %+v", events)
	}
	if next != 5 {
		t.Fatalf("next = 窗口最新 seq 5, got %d", next)
	}

	// 游标=5 之后新到的事件才回放；窗口内升序保持
	if _, _, err := s.AppendInbox(daemonID, approvalEvent("ev_6", "apv_6"), testNow); err != nil {
		t.Fatal(err)
	}
	events, next, err = s.InboxSince(daemonID, next, 0, 10)
	if err != nil || len(events) != 1 || events[0].Seq != 6 || next != 6 {
		t.Fatalf("increment events=%+v next=%d err=%v", events, next, err)
	}
}

func TestInboxTTLCleanup(t *testing.T) {
	s := newStore(t)
	daemonID := "dd_0123456789abcdef0123456789abcdef"
	seedPairing(t, s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ", daemonID)
	if _, _, err := s.AppendInbox(daemonID, approvalEvent("ev_1", "apv_1"), testNow); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Cleanup(testNow + int64(InboxTTL.Seconds()) + 1); err != nil {
		t.Fatal(err)
	}
	events, _, err := s.InboxSince(daemonID, 0, 0, 10)
	if err != nil || len(events) != 0 {
		t.Fatalf("expired events not cleaned up: %+v err=%v", events, err)
	}
}

func TestDecisionFirstWinsAndExpiry(t *testing.T) {
	s := newStore(t)
	daemonID := "dd_0123456789abcdef0123456789abcdef"
	seedPairing(t, s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ", daemonID)
	approvalID := "apv_1"
	event := approvalEvent("ev_1", approvalID)
	event.DaemonID = daemonID
	if _, _, err := s.AppendInbox(daemonID, event, testNow); err != nil {
		t.Fatal(err)
	}
	if err := s.PutPending(Pending{
		ApprovalID: approvalID, DaemonID: daemonID, Event: event, Status: "pending",
		CreatedAt: testNow, ExpiresAt: testNow + 300,
	}); err != nil {
		t.Fatal(err)
	}

	status, p, err := s.ApplyDecision(approvalID, daemonID, "approved", "", testNow+1)
	if err != nil || status != wire.AckAccepted || p.Decision != "approved" {
		t.Fatalf("status=%v p=%+v err=%v", status, p, err)
	}
	status, _, err = s.ApplyDecision(approvalID, daemonID, "denied", "", testNow+2)
	if err != nil || status != wire.AckAlreadyDecided {
		t.Fatalf("duplicate decision status=%v err=%v", status, err)
	}
	if status, _, _ := s.ApplyDecision(approvalID, "dd_other", "deny", "", testNow); status != wire.AckUnknown {
		t.Fatalf("cross-daemon decision status=%v", status)
	}
	if status, _, _ := s.ApplyDecision("apv_missing", daemonID, "deny", "", testNow); status != wire.AckUnknown {
		t.Fatalf("unknown approval status=%v", status)
	}

	// 过期审批：决策返回 expired。
	if err := s.PutPending(Pending{
		ApprovalID: "apv_old", DaemonID: daemonID, Event: event, Status: "pending",
		CreatedAt: testNow, ExpiresAt: testNow + 10,
	}); err != nil {
		t.Fatal(err)
	}
	status, _, err = s.ApplyDecision("apv_old", daemonID, "approved", "", testNow+11)
	if err != nil || status != wire.AckExpired {
		t.Fatalf("expired status=%v err=%v", status, err)
	}
}

func TestUndeliveredDecisions(t *testing.T) {
	s := newStore(t)
	daemonID := "dd_0123456789abcdef0123456789abcdef"
	event := approvalEvent("ev_1", "apv_1")
	event.DaemonID = daemonID
	_ = s.PutPending(Pending{
		ApprovalID: "apv_1", DaemonID: daemonID, Event: event, Status: "pending",
		CreatedAt: testNow, ExpiresAt: testNow + 300,
	})
	if _, _, err := s.ApplyDecision("apv_1", daemonID, "approved", "", testNow+1); err != nil {
		t.Fatal(err)
	}
	items, err := s.UndeliveredDecisions(daemonID, testNow+2)
	if err != nil || len(items) != 1 || items[0].Decision != "approved" {
		t.Fatalf("items=%+v err=%v", items, err)
	}
	if err := s.MarkDecisionDelivered("apv_1"); err != nil {
		t.Fatal(err)
	}
	items, _ = s.UndeliveredDecisions(daemonID, testNow+3)
	if len(items) != 0 {
		t.Fatalf("delivered still returned: %+v", items)
	}
}

// TestApplyDecisionChoiceRoundTrip 选项型审批:choice 随决策同事务落库,
// UndeliveredDecisions 补发窗口原样带回(重连回放的取数路径即此)。
func TestApplyDecisionChoiceRoundTrip(t *testing.T) {
	s := newStore(t)
	daemonID := "dd_0123456789abcdef0123456789abcdef"
	event := approvalEvent("ev_1", "apv_1")
	event.DaemonID = daemonID
	_ = s.PutPending(Pending{
		ApprovalID: "apv_1", DaemonID: daemonID, Event: event, Status: "pending",
		CreatedAt: testNow, ExpiresAt: testNow + 300,
	})
	status, p, err := s.ApplyDecision("apv_1", daemonID, "deny", "Session cookie", testNow+1)
	if err != nil || status != wire.AckAccepted {
		t.Fatalf("status=%v err=%v", status, err)
	}
	if p.Choice != "Session cookie" {
		t.Fatalf("choice not persisted: %+v", p)
	}

	// 补发窗口带回 choice;标记送达后消失
	items, err := s.UndeliveredDecisions(daemonID, testNow+2)
	if err != nil || len(items) != 1 || items[0].Choice != "Session cookie" {
		t.Fatalf("replay items=%+v err=%v", items, err)
	}
	_ = s.MarkDecisionDelivered("apv_1")
	items, _ = s.UndeliveredDecisions(daemonID, testNow+3)
	if len(items) != 0 {
		t.Fatalf("delivered still returned: %+v", items)
	}
}

func TestRestartPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	daemonID := "dd_0123456789abcdef0123456789abcdef"
	seedPairing(t, s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ", daemonID)
	if _, _, err := s.AppendInbox(daemonID, approvalEvent("ev_1", "apv_1"), testNow); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if _, err := s2.Daemon(daemonID); err != nil {
		t.Fatalf("daemon lost after restart: %v", err)
	}
	events, _, err := s2.InboxSince(daemonID, 0, 0, 10)
	if err != nil || len(events) != 1 {
		t.Fatalf("events lost after restart: %+v err=%v", events, err)
	}
}

func TestParseTier(t *testing.T) {
	if tier, ok := ParseTier(""); !ok || tier != TierFree {
		t.Fatalf("empty should be free: %q %v", tier, ok)
	}
	if tier, ok := ParseTier(" PRO "); !ok || tier != TierPro {
		t.Fatalf("case and whitespace should be tolerated: %q %v", tier, ok)
	}
	if _, ok := ParseTier("enterprise"); ok {
		t.Fatal("unrecognized tier should be rejected")
	}
}

// TestMigrateV1ToV2 构造 v1 形态的库(版本=1、Daemon 无新字段),
// 验证 Open 时回填 Tier 与 LastSeenAt,且二次打开幂等。
func TestMigrateV1ToV2(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.db")
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	createdAt := int64(1_700_000_000)
	if err := db.Update(func(tx *bolt.Tx) error {
		for _, name := range []string{"meta", "daemons", "devices", "pending", "inbox", "event_ids", "la_tokens", "pairing_codes"} {
			if _, err := tx.CreateBucketIfNotExists([]byte(name)); err != nil {
				return err
			}
		}
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], 1)
		if err := tx.Bucket([]byte("meta")).Put([]byte("schema_version"), buf[:]); err != nil {
			return err
		}
		old := fmt.Appendf(nil, `{"id":"dd_old000000","name":"legacy","cred_hash":"h","created_at":%d,"last_seq":3}`, createdAt)
		return tx.Bucket([]byte("daemons")).Put([]byte("dd_old000000"), old)
	}); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	d, err := s.Daemon("dd_old000000")
	if err != nil {
		t.Fatal(err)
	}
	if d.Tier != TierFree || d.LastSeenAt != createdAt {
		t.Fatalf("migration backfill failed: tier=%q last_seen=%d want free/%d", d.Tier, d.LastSeenAt, createdAt)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// 二次打开幂等。
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if d, err = s2.Daemon("dd_old000000"); err != nil || d.LastSeenAt != createdAt {
		t.Fatalf("second open should be idempotent: %+v %v", d, err)
	}
}

func TestPairWritesTierAndTouchDaemon(t *testing.T) {
	s := newStore(t)
	code := "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	seedPairing(t, s, code, "dd_0123456789abcdef0123456789abcdef")
	daemon, _ := pairDeviceTier(t, s, code, TierPro)
	if daemon.Tier != TierPro {
		t.Fatalf("tier should be written to daemon: %q", daemon.Tier)
	}
	d, err := s.Daemon(daemon.ID)
	if err != nil || d.Tier != TierPro {
		t.Fatalf("tier not persisted: %+v %v", d, err)
	}
	if err := s.TouchDaemon(daemon.ID, testNow+100); err != nil {
		t.Fatal(err)
	}
	if d, _ = s.Daemon(daemon.ID); d.LastSeenAt != testNow+100 {
		t.Fatalf("LastSeenAt not refreshed: %d", d.LastSeenAt)
	}
}

// TestSetDaemonTier 权益翻转改档:落盘且顺带刷新 last_seen。
func TestSetDaemonTier(t *testing.T) {
	s := newStore(t)
	code := "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	seedPairing(t, s, code, "dd_0123456789abcdef0123456789abcdef")
	daemon, _ := pairDeviceTier(t, s, code, TierFree)

	if err := s.SetDaemonTier(daemon.ID, TierPro, testNow+200); err != nil {
		t.Fatal(err)
	}
	d, err := s.Daemon(daemon.ID)
	if err != nil || d.Tier != TierPro || d.LastSeenAt != testNow+200 {
		t.Fatalf("tier change not persisted: %+v err=%v", d, err)
	}
	// 不存在的 daemon 报 NotFound,不静默。
	if err := s.SetDaemonTier("dd_ff", TierFree, testNow); err != ErrNotFound {
		t.Fatalf("unknown daemon should be NotFound: %v", err)
	}
}

// TestResetAllDaemonTiers 一次性清档:pro 全清 free、free 原样、计数正确、
// 不触碰 LastSeenAt(档位清理不是活跃信号)。
func TestResetAllDaemonTiers(t *testing.T) {
	s := newStore(t)
	seedPairing(t, s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "dd_0123456789abcdef0123456789abcdef")
	seedPairing(t, s, "ZYXWVUTSRQPONMLKJIHGFEDCBA", "dd_ffeeddfeeddfeeddfeeddfeeddfeedd")

	proDaemon, _ := pairDeviceTier(t, s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ", TierPro)
	if err := s.SetDaemonTier(proDaemon.ID, TierPro, testNow+300); err != nil {
		t.Fatal(err)
	}
	freeDaemon, _ := pairDeviceTier(t, s, "ZYXWVUTSRQPONMLKJIHGFEDCBA", TierFree)

	reset, err := s.ResetAllDaemonTiers()
	if err != nil {
		t.Fatal(err)
	}
	if reset != 1 {
		t.Fatalf("only the pro daemon should be reset, got %d", reset)
	}
	d, err := s.Daemon(proDaemon.ID)
	if err != nil || d.Tier != TierFree {
		t.Fatalf("pro daemon not reset: %+v err=%v", d, err)
	}
	if d.LastSeenAt != testNow+300 {
		t.Fatalf("LastSeenAt must be untouched: %d", d.LastSeenAt)
	}
	if f, err := s.Daemon(freeDaemon.ID); err != nil || f.Tier != TierFree {
		t.Fatalf("free daemon must stay free: %+v err=%v", f, err)
	}
	// 幂等:再清一遍零改写
	if reset, err := s.ResetAllDaemonTiers(); err != nil || reset != 0 {
		t.Fatalf("second sweep must be a no-op: reset=%d err=%v", reset, err)
	}
}

func TestUpdateDeviceAPNSToken(t *testing.T) {
	s := newStore(t)
	code := "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	seedPairing(t, s, code, "dd_0123456789abcdef0123456789abcdef")
	_, device := pairDevice(t, s, code)
	newToken := strings.Repeat("a", 64)
	if err := s.UpdateDeviceAPNSToken(device.ID, newToken, "sandbox", testNow+50); err != nil {
		t.Fatal(err)
	}
	d, err := s.Device(device.ID)
	if err != nil || d.APNSToken != newToken || d.APNSEnv != "sandbox" || d.LastSeenAt != testNow+50 {
		t.Fatalf("token not updated: %+v %v", d, err)
	}
	// 空 env 保持原值（旧 App 只报 token）
	if err := s.UpdateDeviceAPNSToken(device.ID, newToken+"b", "", testNow+60); err != nil {
		t.Fatal(err)
	}
	if d, _ = s.Device(device.ID); d.APNSEnv != "sandbox" {
		t.Fatalf("empty env must preserve: %+v", d)
	}
}

func TestDeleteDeviceRemovesLATokens(t *testing.T) {
	s := newStore(t)
	daemonID := "dd_0123456789abcdef0123456789abcdef"
	seedPairing(t, s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ", daemonID)
	_, device := pairDevice(t, s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
	if err := s.PutLAToken(LAToken{
		DeviceID: device.ID, DaemonID: daemonID, SessionID: "sess_1",
		PushToken: "tok", UpdatedAt: testNow,
	}); err != nil {
		t.Fatal(err)
	}
	// 审批级 token（一审批一卡）也必须随设备解绑级联清除。
	if err := s.PutLAToken(LAToken{
		DeviceID: device.ID, DaemonID: daemonID, SessionID: "sess_1",
		ApprovalID: "apv_1", PushToken: "tok-apv", UpdatedAt: testNow,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteDevice(device.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Device(device.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("device should be deleted: %v", err)
	}
	if toks, _ := s.LATokensForDaemon(daemonID); len(toks) != 0 {
		t.Fatalf("LA tokens should be cascade-deleted: %d", len(toks))
	}
}

// TestLATokenApprovalScopedKeys 一审批一卡的 token 键空间：同设备同会话的
// 多条审批各存各的，与旧版 App 的会话级 token 互不覆盖；重复上报覆盖自己。
func TestLATokenApprovalScopedKeys(t *testing.T) {
	s := newStore(t)
	daemonID := "dd_0123456789abcdef0123456789abcdef"
	code := "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	seedPairing(t, s, code, daemonID)
	_, device := pairDevice(t, s, code)

	put := func(approvalID, token string) {
		t.Helper()
		if err := s.PutLAToken(LAToken{
			DeviceID: device.ID, DaemonID: daemonID, SessionID: "sess_1",
			ApprovalID: approvalID, PushToken: token, UpdatedAt: testNow,
		}); err != nil {
			t.Fatal(err)
		}
	}
	put("apv_a", "la-a")
	put("apv_b", "la-b")
	put("", "la-session") // 旧版 App：会话级 token

	if tok, ok, _ := s.LATokenForApproval(device.ID, "apv_a"); !ok || tok.PushToken != "la-a" {
		t.Fatalf("apv_a = %+v ok=%v", tok, ok)
	}
	if tok, ok, _ := s.LATokenForApproval(device.ID, "apv_b"); !ok || tok.PushToken != "la-b" {
		t.Fatalf("apv_b = %+v ok=%v", tok, ok)
	}
	if _, ok, _ := s.LATokenForApproval(device.ID, "apv_missing"); ok {
		t.Fatal("未上报的审批不得命中别的 token")
	}
	if toks, _ := s.LATokensForDaemon(daemonID); len(toks) != 3 {
		t.Fatalf("三条 token 必须并存，实际 %d", len(toks))
	}

	// 同一审批重复上报（token 轮换）覆盖自己，不新增。
	put("apv_a", "la-a2")
	if tok, ok, _ := s.LATokenForApproval(device.ID, "apv_a"); !ok || tok.PushToken != "la-a2" {
		t.Fatalf("apv_a 轮换后 = %+v ok=%v", tok, ok)
	}
	if toks, _ := s.LATokensForDaemon(daemonID); len(toks) != 3 {
		t.Fatalf("轮换不得新增行，实际 %d", len(toks))
	}

	// 删除互不波及。
	if err := s.DeleteApprovalLAToken(device.ID, "apv_a"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.LATokenForApproval(device.ID, "apv_b"); !ok {
		t.Fatal("删 apv_a 不得波及 apv_b")
	}
	if err := s.DeleteLAToken(device.ID, "sess_1"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.LATokenForApproval(device.ID, "apv_b"); !ok {
		t.Fatal("会话级删除不得波及审批级 token")
	}
}

func TestDeleteDaemonCascade(t *testing.T) {
	s := newStore(t)
	daemonID := "dd_0123456789abcdef0123456789abcdef"
	code := "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	seedPairing(t, s, code, daemonID)
	_, device := pairDevice(t, s, code)
	if _, _, err := s.AppendInbox(daemonID, approvalEvent("ev_1", "apv_1"), testNow); err != nil {
		t.Fatal(err)
	}
	event := approvalEvent("ev_1", "apv_1")
	if err := s.PutPending(Pending{
		ApprovalID: "apv_1", DaemonID: daemonID, Event: event, Status: "pending",
		CreatedAt: testNow, ExpiresAt: testNow + 300,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutLAToken(LAToken{
		DeviceID: device.ID, DaemonID: daemonID, SessionID: "sess_1",
		PushToken: "tok", UpdatedAt: testNow,
	}); err != nil {
		t.Fatal(err)
	}

	if err := s.DeleteDaemonCascade(daemonID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Daemon(daemonID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("daemon should be deleted: %v", err)
	}
	if _, err := s.Device(device.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("device should be cascade-deleted: %v", err)
	}
	if toks, _ := s.LATokensForDaemon(daemonID); len(toks) != 0 {
		t.Fatalf("LA tokens should be cascade-deleted: %d", len(toks))
	}
	if events, _, _ := s.InboxSince(daemonID, 0, 0, 10); len(events) != 0 {
		t.Fatalf("inbox should be cascade-deleted: %+v", events)
	}
	if items, _ := s.PendingForDaemon(daemonID, testNow); len(items) != 0 {
		t.Fatalf("pending should be cascade-deleted: %+v", items)
	}
	if _, err := s.GetPending("apv_1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("pending record should be cascade-deleted: %v", err)
	}
}

func TestCleanupIdentities(t *testing.T) {
	s := newStore(t)
	staleID := "dd_stale0000000000000000000000000"
	freshID := "dd_fresh0000000000000000000000000"
	seedPairing(t, s, "ABCDEFGHIJKLMNOP", staleID)
	seedPairing(t, s, "QRSTUVWXYZ234567", freshID)
	_, staleDev := pairDevice(t, s, "ABCDEFGHIJKLMNOP")

	day := int64(86400)
	fresh := testNow + 31*day
	if err := s.TouchDaemon(freshID, fresh); err != nil {
		t.Fatal(err)
	}

	// 30 天 TTL:stale 距建号 31 天被清,fresh 刚续期保留;device 维度禁用。
	removedDaemons, removedDevices, err := s.CleanupIdentities(fresh, 30*24*time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	if removedDaemons != 1 || removedDevices != 0 {
		t.Fatalf("removed=(%d,%d) want (1,0)", removedDaemons, removedDevices)
	}
	if _, err := s.Daemon(staleID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("stale daemon should be cleaned up: %v", err)
	}
	if _, err := s.Device(staleDev.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("device of stale daemon should be cascade-deleted: %v", err)
	}
	if _, err := s.Daemon(freshID); err != nil {
		t.Fatalf("active daemon should not be cleaned up: %v", err)
	}

	// TTL=0 全禁用,零操作。
	if n, m, err := s.CleanupIdentities(fresh+10*day, 0, 0); err != nil || n != 0 || m != 0 {
		t.Fatalf("should be a no-op when disabled: (%d,%d) %v", n, m, err)
	}
}

// TestCleanupReturnsExpiredPendings Cleanup 返回本轮新翻转 expired 的 pending,
// 供清理循环为旧 daemon 合成 approval_closed;已决与未到期者不出现在返回里,
// 重复清理幂等不重复返回。
func TestCleanupReturnsExpiredPendings(t *testing.T) {
	s := newStore(t)
	daemonID := "dd_0123456789abcdef0123456789abcdef"
	seedPairing(t, s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ", daemonID)

	seed := func(approvalID string, expires int64, decide bool) {
		t.Helper()
		ev := approvalEvent("ev_"+approvalID, approvalID)
		if _, _, err := s.AppendInbox(daemonID, ev, testNow); err != nil {
			t.Fatal(err)
		}
		if err := s.PutPending(Pending{
			ApprovalID: approvalID, DaemonID: daemonID, Event: ev, Status: "pending",
			CreatedAt: testNow, ExpiresAt: expires,
		}); err != nil {
			t.Fatal(err)
		}
		if decide {
			if _, _, err := s.ApplyDecision(approvalID, daemonID, "approved", "", testNow+1); err != nil {
				t.Fatal(err)
			}
		}
	}
	seed("apv_late", testNow+3600, false)
	seed("apv_due", testNow+300, false)
	seed("apv_done", testNow+300, true)

	expired, err := s.Cleanup(testNow + 301)
	if err != nil {
		t.Fatal(err)
	}
	if len(expired) != 1 || expired[0].ApprovalID != "apv_due" || expired[0].Status != "expired" {
		t.Fatalf("expired = %+v", expired)
	}
	if p, err := s.GetPending("apv_due"); err != nil || p.Status != "expired" {
		t.Fatalf("pending not flipped: %+v err=%v", p, err)
	}
	if again, err := s.Cleanup(testNow + 301); err != nil || len(again) != 0 {
		t.Fatalf("repeat cleanup = %+v err=%v", again, err)
	}
}

// TestSchemaV3AdditiveFields v3 增量字段(Daemon.LastIP / Device.PushToStartToken)
// 写入后跨重启持久;剪枝(置空)路径生效。纯增量 JSON 免迁移。
func TestSchemaV3AdditiveFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	daemonID := "dd_0123456789abcdef0123456789abcdef"
	seedPairing(t, s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ", daemonID)
	_, dev := pairDevice(t, s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
	if err := s.SetDaemonObservedIP(daemonID, "203.0.113.9", testNow); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPushToStartToken(dev.ID, "pts-token", testNow); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	d, err := s2.Daemon(daemonID)
	if err != nil || d.LastIP != "203.0.113.9" {
		t.Fatalf("daemon = %+v err=%v", d, err)
	}
	got, err := s2.Device(dev.ID)
	if err != nil || got.PushToStartToken != "pts-token" {
		t.Fatalf("device = %+v err=%v", got, err)
	}
	// 410 剪枝路径:置空。
	if err := s2.SetPushToStartToken(dev.ID, "", testNow+1); err != nil {
		t.Fatal(err)
	}
	if got, err = s2.Device(dev.ID); err != nil || got.PushToStartToken != "" {
		t.Fatalf("push-to-start token not cleared: %+v err=%v", got, err)
	}
}

// TestPairSupersedesForeignDeviceSameToken 换绑机:同一台手机(APNs token 相同)
// 从 daemon A 改配 daemon B 时,A 名下旧设备行必须级联清除——否则旧机器审批
// 照发横幅,而 App 凭据已随新配对覆盖,永远无法决策也回放不到(幽灵横幅,
// 2026-11-04 真机「前台有横幅、收件箱永远没有」的确定性根因)。
func TestPairSupersedesForeignDeviceSameToken(t *testing.T) {
	s := newStore(t)
	daemonA := "dd_0123456789abcdef0123456789abcdef"
	daemonB := "dd_ffffffffffffffffffffffffffffffff"

	seedPairing(t, s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ", daemonA)
	secretA, err := pairing.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	old := Device{ID: pairing.NewDeviceID(), CredHash: pairing.SecretHash(secretA),
		Name: "iPhone", APNSToken: "tok-iphone"}
	if _, _, _, err := s.Pair(pairing.CodeHash("ABCDEFGHIJKLMNOPQRSTUVWXYZ"), old, TierFree, testNow, false); err != nil {
		t.Fatal(err)
	}

	// 同一部手机(同 token)改配 daemon B
	seedPairing(t, s, "ABCDEFGHIJKLMNOPQRSTUV", daemonB)
	secretB, err := pairing.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	fresh := Device{ID: pairing.NewDeviceID(), CredHash: pairing.SecretHash(secretB),
		Name: "iPhone", APNSToken: "tok-iphone"}
	if _, _, _, err := s.Pair(pairing.CodeHash("ABCDEFGHIJKLMNOPQRSTUV"), fresh, TierFree, testNow, false); err != nil {
		t.Fatal(err)
	}

	// 旧 daemon 名下的孤儿设备行已被清除
	if _, err := s.Device(old.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("stale cross-daemon device row should be deleted, err = %v", err)
	}
	// 新设备行在
	if _, err := s.Device(fresh.ID); err != nil {
		t.Fatalf("fresh device row missing: %v", err)
	}
}

// 对照:换绑清扫只按 token 匹配——另一台真手机(不同 token)配到另一台
// daemon 时,任何已有设备行都不受波及(多台手机各配各的互不误伤)。
func TestPairKeepsOtherTokens(t *testing.T) {
	s := newStore(t)
	daemonA := "dd_0123456789abcdef0123456789abcdef"
	daemonB := "dd_ffffffffffffffffffffffffffffffff"
	seedPairing(t, s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ", daemonA)
	secretA, _ := pairing.NewSecret()
	other := Device{ID: pairing.NewDeviceID(), CredHash: pairing.SecretHash(secretA),
		Name: "iPad", APNSToken: "tok-ipad"}
	if _, _, _, err := s.Pair(pairing.CodeHash("ABCDEFGHIJKLMNOPQRSTUVWXYZ"), other, TierFree, testNow, false); err != nil {
		t.Fatal(err)
	}

	// 另一台手机(token 不同)配到另一台 daemon
	seedPairing(t, s, "ABCDEFGHIJKLMNOPQRSTUV", daemonB)
	secretB, _ := pairing.NewSecret()
	fresh := Device{ID: pairing.NewDeviceID(), CredHash: pairing.SecretHash(secretB),
		Name: "iPhone", APNSToken: "tok-iphone"}
	if _, _, _, err := s.Pair(pairing.CodeHash("ABCDEFGHIJKLMNOPQRSTUV"), fresh, TierFree, testNow, false); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.VerifyDevice(other.ID, secretA); !ok {
		t.Fatal("device with different token must survive pairing of another phone")
	}
}

// TestPairKeepsOtherDaemonsWhenRequested 多主机支持:keepOtherDaemons=true 时,
// 同一台手机(同 token)配到 daemon B 不得驱逐 daemon A 名下的设备行——
// 同一部 iPhone 同时绑定两台开发机是合法稳态(2026-11-23 多主机方案)。
func TestPairKeepsOtherDaemonsWhenRequested(t *testing.T) {
	s := newStore(t)
	daemonA := "dd_0123456789abcdef0123456789abcdef"
	daemonB := "dd_ffffffffffffffffffffffffffffffff"

	seedPairing(t, s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ", daemonA)
	secretA, err := pairing.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	first := Device{ID: pairing.NewDeviceID(), CredHash: pairing.SecretHash(secretA),
		Name: "iPhone", APNSToken: "tok-iphone"}
	if _, _, _, err := s.Pair(pairing.CodeHash("ABCDEFGHIJKLMNOPQRSTUVWXYZ"), first, TierFree, testNow, true); err != nil {
		t.Fatal(err)
	}

	// 同一部手机(同 token)再配 daemon B,keep=true
	seedPairing(t, s, "ABCDEFGHIJKLMNOPQRSTUV", daemonB)
	secretB, err := pairing.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	second := Device{ID: pairing.NewDeviceID(), CredHash: pairing.SecretHash(secretB),
		Name: "iPhone", APNSToken: "tok-iphone"}
	if _, _, _, err := s.Pair(pairing.CodeHash("ABCDEFGHIJKLMNOPQRSTUV"), second, TierFree, testNow, true); err != nil {
		t.Fatal(err)
	}

	// daemon A 名下的行完好(凭据仍可验证);两行并存。
	if _, ok := s.VerifyDevice(first.ID, secretA); !ok {
		t.Fatal("keep_other_daemons must not evict the other daemon's device row")
	}
	for _, id := range []string{first.ID, second.ID} {
		if _, err := s.Device(id); err != nil {
			t.Fatalf("device row %s missing: %v", id, err)
		}
	}
}

// TestPairKeepFlagStillSupersedesSameDaemon keep=true 不豁免同 daemon 驱逐:
// 一台开发机只绑一台现役手机(1 host → 1 device 不变量),旧行级联清 LA token。
func TestPairKeepFlagStillSupersedesSameDaemon(t *testing.T) {
	s := newStore(t)
	daemonID := "dd_0123456789abcdef0123456789abcdef"

	seedPairing(t, s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ", daemonID)
	secretA, err := pairing.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	old := Device{ID: pairing.NewDeviceID(), CredHash: pairing.SecretHash(secretA),
		Name: "iPhone", APNSToken: "tok-iphone"}
	if _, _, _, err := s.Pair(pairing.CodeHash("ABCDEFGHIJKLMNOPQRSTUVWXYZ"), old, TierFree, testNow, true); err != nil {
		t.Fatal(err)
	}
	if err := s.PutLAToken(LAToken{DeviceID: old.ID, DaemonID: daemonID,
		SessionID: "sess_keep", PushToken: "tok", UpdatedAt: testNow}); err != nil {
		t.Fatal(err)
	}

	// 同 daemon 重配对(凭据轮换),keep=true
	seedPairing(t, s, "ABCDEFGHIJKLMNOPQRSTUV", daemonID)
	secretB, err := pairing.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	fresh := Device{ID: pairing.NewDeviceID(), CredHash: pairing.SecretHash(secretB),
		Name: "iPhone", APNSToken: "tok-iphone"}
	if _, _, _, err := s.Pair(pairing.CodeHash("ABCDEFGHIJKLMNOPQRSTUV"), fresh, TierFree, testNow, true); err != nil {
		t.Fatal(err)
	}

	if _, err := s.Device(old.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("same-daemon re-pair must evict the old row even with keep=true, err = %v", err)
	}
	if _, ok := s.VerifyDevice(fresh.ID, secretB); !ok {
		t.Fatal("fresh device row must verify")
	}
}
