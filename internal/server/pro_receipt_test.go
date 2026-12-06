package server

// Pro 档位收据验签的端点级回归:
// - 自建部署(verifier nil)自报直通——v1 行为回归钉;
// - 验签部署:自报 pro 缺失/伪造凭证降 free(配对照常成功),有效凭证落 pro;
// - token 改档升 pro 须过闸:422 带 machine-readable reason,但 **token 已
//   先行落库**(2026-12-06 语义变更——收据被拒不连坐 APNs token,否则收据
//   被拒用户在 410 剪枝后彻底收不到推送),降 free 恒放行。
// 验签本体细节(链/签名/payload 裁决/宽限期)由 proentitlement 包测试覆盖,
// 这里只用自签测试链当「能通过验签的凭证」供给方。

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/devpilot-app/apns/internal/pairing"
	"github.com/devpilot-app/apns/internal/proentitlement"
	"github.com/devpilot-app/apns/internal/store"
)

// proFixture 自签 root+leaf 两级链供给的端点级凭证工厂。
type proFixture struct {
	verifier *proentitlement.Verifier // 生产策略(仅 Production)
	staging  *proentitlement.Verifier // staging 策略(Production+Sandbox)
	// jws 返回 30 天有效年订阅凭证,签发环境由参数指定(Sandbox/Xcode 子测试用)。
	jws func(env string) string
	// singleCertJWS 返回 x5c 仅 1 张证书的凭证(Xcode 本地测试收据的真实形状)。
	singleCertJWS func(env string) string
	// graceJWS 返回订阅期已过、宽限期 48h 的凭证(Production)。
	graceJWS func() string
}

func buildProFixture(t *testing.T) *proFixture {
	t.Helper()

	mkKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		return key
	}
	rootKey := mkKey()
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "DevPilot Server Test Root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create root: %v", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("parse root: %v", err)
	}
	leafKey := mkKey()
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "DevPilot Server Test Leaf"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, rootCert, &leafKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create leaf: %v", err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}

	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	newVerifier := func(envs []string) *proentitlement.Verifier {
		v, err := proentitlement.NewVerifierWithRoot(proentitlement.Config{
			BundleID:     "com.twotwoba.devpilot",
			ProductIDs:   []string{"com.devpilot.pro.monthly", "com.devpilot.pro.annual", "com.devpilot.pro.lifetime"},
			Environments: envs,
		}, rootPEM)
		if err != nil {
			t.Fatalf("build verifier: %v", err)
		}
		return v
	}

	mkJWS := func(env string) string {
		return signTestJWS(t, leafKey, [][]byte{leafCert.Raw, rootCert.Raw}, map[string]any{
			"transactionId": "1000000123456789",
			"bundleId":      "com.twotwoba.devpilot",
			"productId":     "com.devpilot.pro.annual",
			"environment":   env,
			"purchaseDate":  time.Now().Add(-24 * time.Hour).UnixMilli(),
			"expiresDate":   time.Now().Add(30 * 24 * time.Hour).UnixMilli(),
			"signedDate":    time.Now().UnixMilli(),
		})
	}
	return &proFixture{
		verifier: newVerifier([]string{"Production"}),
		staging:  newVerifier([]string{"Production", "Sandbox"}),
		jws:      mkJWS,
		// singleCertJWS 复刻 Xcode 本地 StoreKit Testing 收据的**真实形状**
		// (2026-12-06 SKTestSession 实测):x5c 只有 1 张自签证书、payload
		// environment=Xcode、gracePeriodExpiresDate 为 null。与 jws() 的
		// 区别只在 x5c 少一张——验签器在「x5c 链过短」处即拒。
		singleCertJWS: func(env string) string {
			return signTestJWS(t, leafKey, [][]byte{leafCert.Raw}, map[string]any{
				"transactionId": "1000000123456791",
				"bundleId":      "com.twotwoba.devpilot",
				"productId":     "com.devpilot.pro.monthly",
				"environment":   env,
				"type":          "Auto-Renewable Subscription",
				"purchaseDate":  time.Now().Add(-24 * time.Hour).UnixMilli(),
				"expiresDate":   time.Now().Add(30 * 24 * time.Hour).UnixMilli(),
				"signedDate":    time.Now().UnixMilli(),
			})
		},
		graceJWS: func() string {
			payload := map[string]any{
				"transactionId": "1000000123456790",
				"bundleId":      "com.twotwoba.devpilot",
				"productId":     "com.devpilot.pro.annual",
				"environment":   "Production",
				"purchaseDate":  time.Now().Add(-48 * time.Hour).UnixMilli(),
				"expiresDate":   time.Now().Add(-time.Hour).UnixMilli(),
				"signedDate":    time.Now().UnixMilli(),
				// Apple 续费扣款失败后的服务保留窗:订阅期已过仍 entitled。
				"gracePeriodExpiresDate": time.Now().Add(48 * time.Hour).UnixMilli(),
			}
			return signTestJWS(t, leafKey, [][]byte{leafCert.Raw, rootCert.Raw}, payload)
		},
	}
}

// signTestJWS 组装并真签一份 JWS(header x5c 为 base64(DER),签名 ES256 raw R||S)。
func signTestJWS(t *testing.T, key *ecdsa.PrivateKey, x5cDERs [][]byte, payload map[string]any) string {
	t.Helper()

	x5c := make([]string, 0, len(x5cDERs))
	for _, der := range x5cDERs {
		x5c = append(x5c, base64.StdEncoding.EncodeToString(der))
	}
	seg := func(v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	h, p := seg(map[string]any{"alg": "ES256", "x5c": x5c}), seg(payload)
	digest := sha256.Sum256([]byte(h + "." + p))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return h + "." + p + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// pairWithTier 登记配对会话并以给定 tier/pro_jws 兑换,返回状态码与响应体。
func (e *testEnv) pairWithTier(t *testing.T, tier, proJWS string) (int, map[string]any) {
	t.Helper()
	resp, body := e.post(t, "/v1/pairing/sessions", map[string]any{
		"code": testCode, "daemon_id": testDaemonID,
		"daemon_cred_hash": pairing.SecretHash(testSecret),
		"daemon_name":      "Eric's MacBook",
		"expires_at":       time.Now().Add(10 * time.Minute).Unix(),
	}, "")
	if resp.StatusCode != 201 {
		t.Fatalf("register pairing session HTTP %d: %s", resp.StatusCode, body)
	}
	req := map[string]any{
		"code": testCode, "apns_token": "fake-token", "device_name": "iPhone",
	}
	if tier != "" {
		req["tier"] = tier
	}
	if proJWS != "" {
		req["pro_jws"] = proJWS
	}
	resp, body = e.post(t, "/v1/pair", req, "")
	var out map[string]any
	_ = json.Unmarshal(body, &out)
	// 回填设备身份,后续 token 端点测试按凭据调用
	if resp.StatusCode == 201 {
		e.deviceID, _ = out["device_id"].(string)
		e.deviceCr, _ = out["device_credential"].(string)
	}
	return resp.StatusCode, out
}

// daemonTier 读库中 daemon 的当前档位。
func (e *testEnv) daemonTier(t *testing.T) store.Tier {
	t.Helper()
	d, err := e.store.Daemon(testDaemonID)
	if err != nil {
		t.Fatalf("load daemon: %v", err)
	}
	return d.Tier
}

// —— pair 端点 ——

// 自建部署回归:verifier 为 nil 时自报 pro 直通(v1 行为,不变)。
func TestPairTierUnenforcedClaimsPro(t *testing.T) {
	env := newTestEnv(t)
	status, out := env.pairWithTier(t, "pro", "")
	if status != 201 {
		t.Fatalf("pair HTTP %d: %v", status, out)
	}
	if out["tier"] != "pro" {
		t.Fatalf("unenforced should honor claimed pro, got %v", out["tier"])
	}
	if env.daemonTier(t) != store.TierPro {
		t.Fatalf("daemon tier should be pro, got %s", env.daemonTier(t))
	}
}

// 验签部署:自报 pro 无凭证 → 配对照常成功,降 free(配对永不因档位失败)。
func TestPairEnforcedProWithoutReceiptDowngrades(t *testing.T) {
	fx := buildProFixture(t)
	env := newTestEnvOpts(t, testEnvOpts{ProVerifier: fx.verifier})
	status, out := env.pairWithTier(t, "pro", "")
	if status != 201 {
		t.Fatalf("pair HTTP %d: %v", status, out)
	}
	if out["tier"] != "free" {
		t.Fatalf("missing receipt should downgrade to free, got %v", out["tier"])
	}
	if env.daemonTier(t) != store.TierFree {
		t.Fatalf("daemon tier should be free, got %s", env.daemonTier(t))
	}
}

// 验签部署:有效 Apple 签名凭证 → 落 pro。
func TestPairEnforcedProWithValidReceipt(t *testing.T) {
	fx := buildProFixture(t)
	env := newTestEnvOpts(t, testEnvOpts{ProVerifier: fx.verifier})
	status, out := env.pairWithTier(t, "pro", fx.jws("Production"))
	if status != 201 {
		t.Fatalf("pair HTTP %d: %v", status, out)
	}
	if out["tier"] != "pro" {
		t.Fatalf("valid receipt should grant pro, got %v (resp %v)", out["tier"], out)
	}
	if env.daemonTier(t) != store.TierPro {
		t.Fatalf("daemon tier should be pro, got %s", env.daemonTier(t))
	}
}

// 生产策略(Production+Sandbox)收 Sandbox 凭证——TestFlight 内购走 Sandbox,
// 官方部署不得误伤(2026-12-05 生产 boot 日志 environments 含 Sandbox)。
func TestPairEnforcedSandboxReceiptAccepted(t *testing.T) {
	fx := buildProFixture(t)
	env := newTestEnvOpts(t, testEnvOpts{ProVerifier: fx.staging})
	status, out := env.pairWithTier(t, "pro", fx.jws("Sandbox"))
	if status != 201 {
		t.Fatalf("pair HTTP %d: %v", status, out)
	}
	if out["tier"] != "pro" {
		t.Fatalf("sandbox receipt should grant pro on staging policy, got %v", out["tier"])
	}
}

// 环境白名单兜底:证书链完整但 environment=Xcode 的凭证在生产策略下降 free。
// 注意真实 Xcode 收据到不了这一步(见下一个用例)——本用例钉的是「即便链
// 完整,Xcode 环境也不兑换官方档位」这条纵深防线。
func TestPairEnforcedXcodeReceiptDowngraded(t *testing.T) {
	fx := buildProFixture(t)
	env := newTestEnvOpts(t, testEnvOpts{ProVerifier: fx.verifier})
	status, out := env.pairWithTier(t, "pro", fx.jws("Xcode"))
	if status != 201 {
		t.Fatalf("pair HTTP %d: %v", status, out)
	}
	if out["tier"] != "free" {
		t.Fatalf("xcode receipt should downgrade, got %v", out["tier"])
	}
	if env.daemonTier(t) != store.TierFree {
		t.Fatalf("daemon tier should be free, got %s", env.daemonTier(t))
	}
}

// Xcode 本地 StoreKit Testing 收据的**真实形状**(x5c 仅 1 张自签证书,2026-12-06
// 实测)降 free——即便白名单含 Sandbox 也救不了;2026-12-05 生产取证即此:
// 开发者在 Xcode 里买的 Pro 被官方 relay 判 free(设计使然)。
func TestPairEnforcedStoreKitTestingShapeDowngraded(t *testing.T) {
	fx := buildProFixture(t)
	env := newTestEnvOpts(t, testEnvOpts{ProVerifier: fx.staging})
	status, out := env.pairWithTier(t, "pro", fx.singleCertJWS("Xcode"))
	if status != 201 {
		t.Fatalf("pair HTTP %d: %v", status, out)
	}
	if out["tier"] != "free" {
		t.Fatalf("StoreKit Testing receipt should downgrade, got %v", out["tier"])
	}
	if env.daemonTier(t) != store.TierFree {
		t.Fatalf("daemon tier should be free, got %s", env.daemonTier(t))
	}
}

// 验签部署:伪造/垃圾凭证 → 降 free。
func TestPairEnforcedProWithGarbageReceipt(t *testing.T) {
	fx := buildProFixture(t)
	env := newTestEnvOpts(t, testEnvOpts{ProVerifier: fx.verifier})
	status, out := env.pairWithTier(t, "pro", "eyJhbGciOiJub25lIn0.e30.AAAA")
	if status != 201 {
		t.Fatalf("pair HTTP %d: %v", status, out)
	}
	if env.daemonTier(t) != store.TierFree {
		t.Fatalf("garbage receipt should downgrade, got %s", env.daemonTier(t))
	}
}

// —— token 端点(权益同步) ——

// 升 pro 无凭证 → 422 带 reason=missing;档位不落,但 **token 已先行落库**
// (2026-12-06 语义变更:收据被拒不连坐 APNs token,重装/token 轮换自愈不受阻)。
func TestDeviceTokenRejectedUpgradeStillPersistsToken(t *testing.T) {
	fx := buildProFixture(t)
	env := newTestEnvOpts(t, testEnvOpts{ProVerifier: fx.verifier})
	if status, _ := env.pairWithTier(t, "", ""); status != 201 {
		t.Fatalf("pair HTTP %d", status)
	}
	resp, body := env.post(t, "/v1/devices/token", map[string]any{
		"apns_token": "new-token", "tier": "pro",
	}, env.deviceCr)
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("upgrade without receipt: want 422, got %d: %s", resp.StatusCode, body)
	}
	var out map[string]any
	_ = json.Unmarshal([]byte(body), &out)
	if out["reason"] != string(proentitlement.ReasonMissing) {
		t.Fatalf("422 body must carry machine-readable reason=missing, got %v (%s)", out["reason"], body)
	}
	if env.daemonTier(t) != store.TierFree {
		t.Fatalf("tier must stay free, got %s", env.daemonTier(t))
	}
	dev, err := env.store.Device(env.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	if dev.APNSToken != "new-token" {
		t.Fatalf("token must persist through receipt rejection, got %q", dev.APNSToken)
	}
}

// 422 reason 细分类契约:missing(未附)/malformed(垃圾 JWS)/
// environment(Sandbox 打生产策略)/xcode(StoreKit Testing 真实形状:单证书
// x5c,即便白名单含 Sandbox 也判 malformed)各归其位,客户端据此 settled。
// 排障提示:开发机 Xcode 内购的 422 落 reason=malformed,不是 environment。
func TestDeviceTokenRejectionReturnsReason(t *testing.T) {
	fx := buildProFixture(t)
	cases := []struct {
		name string
		jws  string
		fx   func() *proentitlement.Verifier
		want proentitlement.Reason
	}{
		{"missing", "", func() *proentitlement.Verifier { return fx.verifier }, proentitlement.ReasonMissing},
		{"malformed", "a.b.c", func() *proentitlement.Verifier { return fx.verifier }, proentitlement.ReasonMalformed},
		{"environment", fx.jws("Sandbox"), func() *proentitlement.Verifier { return fx.verifier }, proentitlement.ReasonEnvironment},
		{"xcode-single-cert", fx.singleCertJWS("Xcode"), func() *proentitlement.Verifier { return fx.staging }, proentitlement.ReasonMalformed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env := newTestEnvOpts(t, testEnvOpts{ProVerifier: c.fx()})
			if status, _ := env.pairWithTier(t, "", ""); status != 201 {
				t.Fatalf("pair HTTP %d", status)
			}
			req := map[string]any{"apns_token": "tok-" + c.name, "tier": "pro"}
			if c.jws != "" {
				req["pro_jws"] = c.jws
			}
			resp, body := env.post(t, "/v1/devices/token", req, env.deviceCr)
			if resp.StatusCode != http.StatusUnprocessableEntity {
				t.Fatalf("%s: want 422, got %d: %s", c.name, resp.StatusCode, body)
			}
			var out map[string]any
			_ = json.Unmarshal([]byte(body), &out)
			if out["reason"] != string(c.want) {
				t.Fatalf("%s: want reason %s, got %v (%s)", c.name, c.want, out["reason"], body)
			}
		})
	}
}

// 宽限期凭证升 pro → 204 落 pro(2026-12-06 grace 闸)。
func TestDeviceTokenGracePeriodReceiptAccepted(t *testing.T) {
	fx := buildProFixture(t)
	env := newTestEnvOpts(t, testEnvOpts{ProVerifier: fx.verifier})
	if status, _ := env.pairWithTier(t, "", ""); status != 201 {
		t.Fatalf("pair HTTP %d", status)
	}
	resp, body := env.post(t, "/v1/devices/token", map[string]any{
		"apns_token": "new-token", "tier": "pro", "pro_jws": fx.graceJWS(),
	}, env.deviceCr)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("grace receipt should grant pro: want 204, got %d: %s", resp.StatusCode, body)
	}
	if env.daemonTier(t) != store.TierPro {
		t.Fatalf("daemon tier should be pro, got %s", env.daemonTier(t))
	}
}

// 升 pro 带有效凭证 → 204 落 pro;降 free 无凭证恒放行。
func TestDeviceTokenUpgradeWithReceiptAndDowngrade(t *testing.T) {
	fx := buildProFixture(t)
	env := newTestEnvOpts(t, testEnvOpts{ProVerifier: fx.verifier})
	if status, _ := env.pairWithTier(t, "", ""); status != 201 {
		t.Fatalf("pair HTTP %d", status)
	}

	resp, body := env.post(t, "/v1/devices/token", map[string]any{
		"apns_token": "new-token", "tier": "pro", "pro_jws": fx.jws("Production"),
	}, env.deviceCr)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("upgrade with receipt: want 204, got %d: %s", resp.StatusCode, body)
	}
	if env.daemonTier(t) != store.TierPro {
		t.Fatalf("daemon tier should be pro, got %s", env.daemonTier(t))
	}

	resp, _ = env.post(t, "/v1/devices/token", map[string]any{
		"apns_token": "newer-token", "tier": "free",
	}, env.deviceCr)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("downgrade must never be blocked, got %d", resp.StatusCode)
	}
	if env.daemonTier(t) != store.TierFree {
		t.Fatalf("daemon tier should be free, got %s", env.daemonTier(t))
	}
}
