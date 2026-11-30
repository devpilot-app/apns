
package config

import "testing"

// TestSTUNConfig 直连配套的配置语义：显式 listen 原样保留；只设公网地址时
// 隐式补默认监听；二者都空 = responder 关闭。
func TestSTUNConfig(t *testing.T) {
	t.Setenv("STUN_LISTEN", ":3478")
	t.Setenv("STUN_PUBLIC_ADDR", "relay.example.com:3478")
	c, err := FromEnv()
	if err != nil {
		t.Fatalf("from env: %v", err)
	}
	if c.STUNListen != ":3478" || c.STUNPublicAddr != "relay.example.com:3478" {
		t.Fatalf("explicit listen rewritten: %+v", c)
	}

	t.Setenv("STUN_LISTEN", "")
	c, err = FromEnv()
	if err != nil {
		t.Fatalf("from env: %v", err)
	}
	if c.STUNListen != ":3478" {
		t.Fatalf("public addr should imply default listen, got %q", c.STUNListen)
	}

	t.Setenv("STUN_PUBLIC_ADDR", "")
	c, err = FromEnv()
	if err != nil {
		t.Fatalf("from env: %v", err)
	}
	if c.STUNListen != "" || c.STUNPublicAddr != "" {
		t.Fatalf("default must be disabled, got listen=%q public=%q", c.STUNListen, c.STUNPublicAddr)
	}
}
