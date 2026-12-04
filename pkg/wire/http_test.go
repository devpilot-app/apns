package wire

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestHTTPContractVectors 三仓共享的 HTTP 契约向量（testdata/http_contracts.json；
// iOS TestsApp 用同一份文件做 Codable 测试）。纪律与 TestCloudApprovalStateVectors
// 相同：Go 结构解码后重新编码，必须与向量 JSON 逐键一致——多一个键说明
// struct 多发，少一个键说明 iOS 侧期望的字段 relay 发不出。
func TestHTTPContractVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "http_contracts.json"))
	if err != nil {
		t.Fatalf("读取 HTTP 契约向量失败: %v", err)
	}
	var file struct {
		Cases []struct {
			Name string          `json:"name"`
			JSON json.RawMessage `json:"json"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Cases) == 0 {
		t.Fatal("HTTP 契约向量为空")
	}
	canonical := func(b []byte) string {
		var v any
		if err := json.Unmarshal(b, &v); err != nil {
			t.Fatal(err)
		}
		out, _ := json.Marshal(v)
		return string(out)
	}
	for _, c := range file.Cases {
		t.Run(c.Name, func(t *testing.T) {
			var resp FeaturesResponse
			if err := json.Unmarshal(c.JSON, &resp); err != nil {
				t.Fatalf("解码失败: %v", err)
			}
			if resp.ServerTS <= 0 {
				t.Fatalf("server_ts 是必填键: %+v", resp)
			}
			out, err := json.Marshal(resp)
			if err != nil {
				t.Fatal(err)
			}
			if canonical(out) != canonical(c.JSON) {
				t.Fatalf("FeaturesResponse 与向量 JSON 不一致:\n got %s\nwant %s", canonical(out), canonical(c.JSON))
			}
		})
	}
}
