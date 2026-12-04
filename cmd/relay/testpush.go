// test-push 子命令:真机验证的触发工具。
//
// 用 daemon 凭据走 HTTP 传输注入一条测试事件（POST /v1/events），经
// relay→APNs→iPhone；随后长轮询 GET /v1/daemon/wait 等手机的决策回流。
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/devpilot-app/apns/internal/id"
	"github.com/devpilot-app/apns/internal/pairing"
	"github.com/devpilot-app/apns/pkg/wire"
)

func runTestPush(args []string) int {
	fs := flag.NewFlagSet("test-push", flag.ContinueOnError)
	relay := fs.String("relay", "", "relay base URL (defaults to PUBLIC_BASE_URL env var)")
	cred := fs.String("credential", "", "daemon credential dpd_... (required)")
	kind := fs.String("kind", "approval", "event kind: approval | task")
	wait := fs.Duration("wait", 60*time.Second, "how long to wait for the app decision after accept")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	base := strings.TrimRight(*relay, "/")
	if base == "" {
		base = strings.TrimRight(os.Getenv("PUBLIC_BASE_URL"), "/")
	}
	if base == "" || *cred == "" {
		fmt.Fprintln(os.Stderr, "--relay (or PUBLIC_BASE_URL) and --credential are required")
		return 2
	}
	daemonID, _, ok := pairing.ParseCredential(*cred, pairing.DaemonPrefix, pairing.DaemonIDPrefix)
	if !ok {
		fmt.Fprintln(os.Stderr, "--credential is not a valid daemon credential (dpd_)")
		return 2
	}
	env, err := buildTestEnvelope(daemonID, *kind)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}

	// 总预算 = 上报/投递 30s + 决策等待。
	ctx, cancel := context.WithTimeout(context.Background(), *wait+30*time.Second)
	defer cancel()

	fmt.Printf("posting %s event to %s ...\n", env.Type, base)
	// 批量口单条也认：与 hook 的 WAL flush 同一条 ingest 管线。
	body, err := json.Marshal(wire.EventsRequest{Events: []wire.Envelope{*env}})
	if err != nil {
		fmt.Fprintf(os.Stderr, "encode failed: %v\n", err)
		return 1
	}
	acks, err := postEvents(ctx, base, *cred, body)
	if err != nil {
		fmt.Fprintf(os.Stderr, "event upload failed: %v\n", err)
		return 1
	}
	if len(acks) != 1 {
		fmt.Fprintf(os.Stderr, "unexpected ack count: %d\n", len(acks))
		return 1
	}
	if acks[0].Status != wire.AckAccepted {
		fmt.Fprintf(os.Stderr, "relay rejected event: %s (quota gate or invalid credential)\n", acks[0].Status)
		return 1
	}
	fmt.Printf("relay accepted the event; waiting for app decision (up to %s, Ctrl-C to exit)...\n", *wait)
	fmt.Println("→ check the iPhone lock screen notification and tap approve/deny")

	// 长轮询等决策回流：wait 的 decisions[] 即 relay 的补发通道。
	deadline := time.Now().Add(*wait)
	client := &http.Client{Timeout: 40 * time.Second}
	for time.Now().Before(deadline) {
		park := 25 * time.Second
		if left := time.Until(deadline); left < park {
			park = left
		}
		decision, waitErr := waitDecision(ctx, client, base, *cred, park)
		if waitErr != nil {
			if ctx.Err() != nil {
				fmt.Println("timed out while waiting for decision (check the iPhone to see whether the push arrived)")
				return 0
			}
			fmt.Fprintf(os.Stderr, "wait failed: %v\n", waitErr)
			return 1
		}
		if decision != nil {
			fmt.Printf("decision received: %s (approval_id=%s)\n", decision.Decision, decision.ApprovalID)
			return 0
		}
		if waitErr != nil && strings.Contains(waitErr.Error(), "HTTP 429") {
			fmt.Fprintln(os.Stderr, "hint: HTTP 429 on wait — a live hook is long-polling with the same")
			fmt.Fprintln(os.Stderr, "daemon credential; the two waiters supersede each other until rate-limited.")
			fmt.Fprintln(os.Stderr, "stop this machine's hook, then re-run test-push.")
			return 1
		}
	}
	fmt.Println("timed out while waiting for decision (check the iPhone to see whether the push arrived)")
	return 0
}

// postEvents 上报一批事件并返回逐条 ack。
func postEvents(ctx context.Context, base, cred string, body []byte) ([]wire.Ack, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/events", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+cred)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var out wire.EventsResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return out.Acks, nil
}

// waitDecision 挂起一次 wait；decisions 非空时返回第一条（test-push 每次
// 只注入一条审批，first-wins 保证就是它）。
func waitDecision(ctx context.Context, client *http.Client, base, cred string, park time.Duration) (*wire.Decision, error) {
	u := base + "/v1/daemon/wait?timeout=" + fmt.Sprint(int(park.Seconds()))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+cred)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var out wire.WaitResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	if len(out.Decisions) == 0 {
		return nil, nil
	}
	return &out.Decisions[0], nil
}

// buildTestEnvelope 构造测试事件;payload 只用摘要白名单字段。
func buildTestEnvelope(daemonID, kind string) (*wire.Envelope, error) {
	now := time.Now().Unix()
	env := &wire.Envelope{
		V: wire.Version, Kind: wire.KindEvent,
		MsgID:     id.New(),
		EventID:   "ev_testpush_" + id.New(),
		Agent:     wire.AgentClaude,
		DaemonID:  daemonID,
		SessionID: "sess_testpush_" + id.New(),
		TS:        now,
	}
	switch kind {
	case "approval":
		env.Type = wire.EventApprovalRequired
		env.ApprovalID = "apv_testpush_" + id.New()
		env.Payload = wire.Payload{
			SessionTitle:   "DevPilot Test Push",
			ToolName:       "Bash",
			CommandSummary: "echo test-push",
		}
	case "task":
		env.Type = wire.EventTaskComplete
		env.Payload = wire.Payload{
			SessionTitle: "DevPilot Test Push",
			ReplySummary: "Test push completed",
		}
	default:
		return nil, fmt.Errorf("--kind must be approval or task")
	}
	return env, nil
}
