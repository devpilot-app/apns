# DevPilot-APNS 中继服务端设计(relay + APNs 推送)

> 状态:评审稿 v1(2026-10-18)|性质:决策 + 设计文档,**本期不含实现**
> 上游总设计:[DevPilot-Hook守护进程与推送中继设计.md](DevPilot-Hook守护进程与推送中继设计.md)(daemon+relay 通盘;§7 APNs 原理详解、§8 中继架构为本文概要源,本文是其**实现级细化**)
> 关联:[Agent基建总纲与路线图.md](Agent基建总纲与路线图.md)

---

## 1. 定位与范围

DevPilot-APNS 是部署在**云服务器 VPS** 上的推送中继(relay):左手接开发机上的 hook daemon(WSS),右手接 Apple APNs(HTTP/2),按配对 token 把 Agent 事件路由到用户的 iPhone,并把审批决策路由回 daemon。

**它存在的理由**:iOS 后台机制下,App 被杀/锁屏后任何进程内链路(L1)与自建边缘链路(L2)都不可靠;只有 APNs 能保证到达。中继是 daemon 与 APNs 之间唯一合法的桥。

**做**:WSS 接入(daemon/App 两类客户端)、配对路由表、APNs 客户端(.p8 JWT/连接池/410 剪枝)、Live Activity 远程更新转发、投递语义。
**不做**:不读业务内容(只路由,见 §2 安全);不多租户(单租户自部署);不存 payload(日志只记元数据);不做 Web 控制台。

## 2. 三项目关系(两 Go 一 iOS,一条链路)

| | DevPilot | DevPilot-Hook | **DevPilot-APNS(本仓库)** |
|---|---|---|---|
| 形态 | iOS App(Swift/SwiftUI)| Go 常驻 daemon(用户开发机)| **Go relay(云 VPS)** |
| 链路角色 | WSS 客户端(App 端):收推送、上行审批决策 | WSS 客户端(daemon 端):上行事件、收决策 | **中枢:鉴权、路由表、APNs 推送** |
| 代码边界 | 终端/SSH、收件箱 UI、审批面板、Live Activity、RelayChannel 模型、device token 注册 | hook 适配(Claude Code/Codex)、本地网关 127.0.0.1:24543、事件聚合限流、离线缓冲 | relay 全部 + **`pkg/wire` 协议类型库(三端线上协议的单一事实源)** |
| 协议依赖 | 按 JSON 契约实现(Swift Codable 对照) | `go.mod` 引用本仓库 `pkg/wire` | 定义并持有 `pkg/wire` |

```
Claude Code/Codex hooks
   → ① DevPilot-Hook daemon(本地网关 127.0.0.1:24543,事件包封 pkg/wire)
   → ② DevPilot-APNS relay(本仓库:鉴权 → 查路由表 → 选通道)
   → ③ Apple APNs(HTTP/2)/ 或 App WSS 在线直推
   → ④ DevPilot iOS(通知/Live Activity/收件箱)
审批回流:④ decision → ② relay 路由回该 daemon → ① daemon 应答 hook → Agent 继续
```

**线上协议是三端唯一契约**:`pkg/wire`(Go)定义包封与消息结构;iOS 侧按同一 JSON 契约写 Codable;三端各自持有契约测试向量(同一组样例消息必须同解),协议漂移在 CI 层暴露而不是线上。

## 3. 为什么 Go(选型论证)

用户直觉正确,Go 是本组件的合适选择:

1. **APNs 强制 HTTP/2**:`net/http` 打开 `ForceAttemptHTTP2` 即原生 h2(ALPN 自动协商),连接池与多路复用由 Transport 托管,无需第三方 h2 客户端;
2. **并发模型贴合推送 fan-out**:一次审批可能同时打 N 台设备的 alert + M 张 Live Activity 卡,goroutine per push + 信号量限流是教科书场景;channel 天然适合「WSS 收包 → 投递 worker 池」的流水线;
3. **单二进制部署**:VPS 上 scp + systemd unit 即上线;`GOOS=linux GOARCH=amd64` 交叉编译零依赖(选纯 Go 依赖链,sqlite 用 modernc 驱动或改用 bbolt,免 cgo);
4. **与 daemon 同语言**:`pkg/wire` 一份类型两边编译,零漂移;
5. **密码学全齐**:ES256(.p8 JWT 签名)= 标准库 `crypto/ecdsa`(P-256)+ `crypto/sha256`,无需额外依赖。

否决项:Swift(VPS 服务端生态弱)、Node/TS(与 daemon 双份协议类型)、Rust(交付速度不划算)。

## 4. 部署形态

- 单 VPS、单二进制、单 systemd unit(`devpilot-apns.service`);
- TLS:Let's Encrypt `autocert`(golang.org/x/crypto/acme/autocert)自动续期,443 对外;
- 存储:bbolt 单文件(纯 Go、零 schema)默认;数据规模 = 路由表(设备×token),KV 足够,需要复杂查询再迁 sqlite(modernc.org/sqlite);
- 配置:环境变量 + flags(`APNS_KEY_PATH`/`KEY_ID`/`TEAM_ID`/`BUNDLE_ID`/`LISTEN_ADDR`/`DOMAIN`);
- 备份:bbolt 单文件快照即全量(路由表可重建,丢失后果 = 重新配对,故备份策略从宽)。

## 5. 代码骨架

```
devpilot-apns/
├─ cmd/relay/main.go        # 装配:配置/日志/HTTP 服务/wire 包
├─ internal/
│  ├─ wss/                  # WSS 接入:daemon 与 App 两类端点,鉴权,心跳
│  ├─ route/                # 路由表:pairing→device→token;bbolt 存储
│  ├─ apns/                 # APNs 客户端:JWT 缓存/h2 连接/并发闸/错误分类/410 剪枝
│  ├─ pairing/              # 配对码校验、凭据派生、轮换
│  └─ deliver/              # 投递语义:选通道(App WSS 在线直推 vs APNs)、去重、限流
├─ pkg/wire/                # 协议类型库(单一事实源;DevPilot-Hook go.mod 引用)
└─ Docs/
```

WSS 库:gorilla/websocket(生态最广)默认;依赖策略:全部纯 Go,保交叉编译。

## 6. WSS 协议与包封(实现级)

### 6.1 包封(`pkg/wire.Envelope`)

```json
{
  "v": 1,
  "kind": "event | decision | ack | ping",
  "event_id": "uuid —— 幂等键,中继按此去重",
  "type": "session_started | tool_running | tool_finished | approval_required | task_complete",
  "agent": "claude | codex | opencode | gemini | copilot | cursor | grok | qwen",
  "session_id": "daemon 侧会话 id(收件箱单行合并键)",
  "payload": { "title": "...", "command_summary": "...", "reply_summary": "..." },
  "ts": 1760770000
}
```

- payload 字段 = 上游总设计 §4.3 白名单(标题 120/命令 256/回复 80/prompt 200 截断),**中继不做二次校验白名单**(信任 daemon 是自家代码,但日志不落 payload);
- `decision` 消息:`{kind:"decision", approval_id, decision:"allow"|"deny", ts}`;
- 心跳:WSS ping/pong 30s;90s 无 pong 判死,踢出路由。

### 6.2 端点

| 端点 | 鉴权 | 用途 |
|---|---|---|
| `POST /v1/pair` | 一次性配对码 | App 注册:换 App 凭据 + 登记 APNs device token |
| `GET /ws/daemon` | daemon 凭据(Bearer) | daemon 长连接:上行事件/收决策 |
| `GET /ws/app` | App 凭据(Bearer) | App 长连接:收事件直推/上行决策 |
| `GET /healthz`、`GET /metrics` | — | 存活 / Prometheus 文本 |

### 6.3 路由表(bbolt buckets)

```
pairings   key=sha256(配对码)   value={created_at, expires_at, daemon_cred_hash}   # 一次性,用后即焚
devices    key=sha256(配对token) value={apns_token, app_cred_hash, registered_at, last_seen}
la_tokens  key=device_hash+"/"+session_id  value={push_token, updated_at}          # Live Activity 卡,可变
```

## 7. APNs 客户端(核心组件)

### 7.1 鉴权与 JWT 缓存

- `.p8` 私钥文件(0600,systemd 凭据挂载或环境变量路径);启动时解析一次;
- JWT = header `{alg:ES256, kid}` + payload `{iss:TEAM_ID, iat}`,`crypto/ecdsa` P-256 签名;
- **缓存 50 分钟**(有效期 1h,留 10min 余量),`sync.Mutex` 保护,过期前惰性刷新——绝不为每条推送现签。

### 7.2 连接与并发(响应"Go 处理 APNs 并发"的关切)

- 单例 `http.Client{Transport: &http.Transport{ForceAttemptHTTP2: true}}`:h2 多路复用,连接数由 Transport 自动管理(APNs 侧按 provider 限流,观测 429 并退避,不主动开多 client);
- 并发闸:信号量限制在途推送数(默认 64),`context` 超时 10s/条;
- 一次事件的扇出(多设备/多 LA 卡)用 `errgroup` 并发,单条失败不阻塞整批;
- 退避:429 指数退避(0.5s→1s→2s,封顶 30s),按 (topic) 全局退避而非单 token。

### 7.3 响应错误分类(逐类必处理)

| APNs 应答 | 含义 | 处置 |
|---|---|---|
| 200 | 受理 | 记「已受理」即止(APNs 无投递回执闭环,不重试) |
| **410 Unregistered** | device token 失效(卸载/重装/系统刷新) | **立即从路由表剪枝** + 指标告警(剪枝缺失 = 推送黑洞) |
| 429 | 频率超限 | 指数退避;持续 429 = 告警 |
| 403 | 鉴权失败 | **告警级**:`.p8` 被撤销/`kid`/`TEAM_ID` 配错;不重试 |
| 400 | payload 非法 | 常量级 bug,告警并丢弃;不重试 |
| 5xx | APNs 侧故障 | 限次重试(≤2),连接层失败也在此列 |

### 7.4 推送构造

- alert 类:头三件套 `apns-push-type: alert` / `apns-priority: 10` / `apns-interruption-level: time-sensitive`(仅 approval_required);`apns-expiration` 按事件类型(§8);
- body 即 `payload` 白名单字段的 `aps.alert` 投影——**通知里显示什么,服务器就只有什么**;
- background 类预留(收件箱后台同步),v1 不启用。

## 8. 投递语义

| 事件 | APNs expiration | 落盘补发 | 说明 |
|---|---|---|---|
| approval_required | **+300s**(与 hook 超时同源) | 否 | 审批有时效;超时后 daemon 侧已回落终端询问,迟到的推送只会误导 |
| task_complete | +24h | 短窗(内存队列) | 「干完了」晚知道也比不知道好 |
| tool_running/finished | 不打 APNs | — | 只走 Live Activity content-state(§9);App WSS 在线则直推 WSS |
| session_started | 不打 APNs | — | 同上,仅收件箱数据 |

去重:`event_id` 短窗 LRU(10min);App WSS 在线时**跳过 APNs 直推**(省系统横幅,审批决策回流即此路径)。

## 9. Live Activity 远程更新转发

- relay 是**纯转发**:content-state 五字段(`title/statusIcon/statusText/isAlert/updatedAt`)由 daemon 按 `pkg/wire` 生成,relay 原样装进 `liveactivity` 推送;
- 推送体:`{"aps":{"timestamp":..., "event":"update"|"end", "content-state":{...五字段...}, "stale-date": ts+600}}`(stale 10min 与 hook 超时同源;`end` 附 `dismissal-date`);
- token 表:`la_tokens` 按 (device, sessionID) 存;App 端监听 `pushTokenUpdates` 变更即上报,relay 覆盖旧值;
- **content-state 对齐 `AgentActivityAttributes`**(DevPilot 仓库 App/Shared),Widget 层零新做;
- 边界:content-state 由系统解码渲染,结构上不可端到端加密——白名单即防线(上游总设计 §6.4)。

## 10. 配对与安全

- 配对码:daemon `pair` 生成,高熵、一次性、短时效(15min);App 提交 `/v1/pair` 后焚毁,双端各持由配对 token 派生的长期凭据(只存哈希,bbolt 里不落明文);
- 全链路 TLS 强制;WSS 升级时校验 Bearer 凭据并绑定连接↔pairing;
- 轮换:daemon 重新 `pair` 即轮换,旧 pairing 失效、旧连接被踢;App 端 401 → 提示重新配对;
- 单租户泄露 runbook:换配对 token + 重启路由(bbolt 清 `pairings`/`devices`)+ 双端重新配对;`.p8` 泄露:开发者后台撤销 → 重签 → 换钥重启;
- 中继**只路由不读内容**:payload 对它是不透明 JSON(白名单使「读」也无所得)。

## 11. 可观测与运维

- `/metrics`:WSS 在线数(daemon/App 分列)、事件上行速率、APNs 受理/410/429/403 计数、审批决策回流时延 P50/P95、去重命中数;
- 日志:结构化,只记元数据(时间/token 哈希前 8 位/事件类型/字节数),**不落 payload**;
- 告警基线:410 比率突增(token 表腐坏)、403 出现(凭据事故)、WSS 断连风暴、429 持续;
- systemd:`Restart=always` + 看门狗;bbolt 文件入每日快照(可选)。

## 12. 风险清单

| # | 风险 | 等级 | 缓解 |
|---|---|---|---|
| A1 | 410 剪枝缺失 → 推送黑洞 | 高 | 剪枝一级逻辑 + 410 率告警(§7.3) |
| A2 | `.p8` 泄露/撤销 → 全员断推 | 高 | 403 告警;runbook(§10);钥文件 0600 |
| A3 | relay 单点故障 | 中 | 与 L1/L2 三链路独立;systemd 自拉起;监控 |
| A4 | APNs 429 限流风暴(多设备扇出) | 中 | 并发闸 + 全局退避(§7.2) |
| A5 | `pkg/wire` 三端漂移 | 中 | 契约测试向量三仓同源(§2);go.mod 语义化版本 |
| A6 | token 表腐坏/丢失 → 需重新配对 | 低 | bbolt 快照;丢失后果可接受(重新配对 1 分钟) |

## 13. 里程碑与人周估算(量级判断,非承诺)

| 阶段 | 内容 | 人周 |
|---|---|---|
| R0 | `pkg/wire` 协议包 + 契约测试向量(三仓同源基准) | 0.5 |
| R1 | WSS 接入(daemon/App 端点)+ 路由表 + 配对 | 1-1.5 |
| R2 | APNs 客户端(JWT 缓存/h2 并发闸/错误分类/410 剪枝)+ 投递语义 | 1.5 |
| R3 | 部署(VPS/systemd/TLS/监控)+ 与 daemon、App 联调压测(断连重放/去重验证) | 0.75-1 |

**合计 ≈ 3.75-4.5 人周**;总账与总纲一致(原 D0/D3/半 D5 划入本仓库,其余留在 DevPilot-Hook)。本仓库与 DevPilot-Hook 均无外部阻塞,可并行开工,R0 先行(hook 侧等 `pkg/wire` 定稿再接)。

## 14. 验收(relay 侧)

1. App 被杀 + 锁屏,daemon 上行 approval_required → APNs 受理 ≤1s(P95,服务端侧);
2. App WSS 在线时,审批 decision 回流至 daemon ≤200ms(P95);
3. 同 `event_id` 重放去重;relay 重启后路由表完整恢复(bbolt 持久化);
4. 卸载 App 后再推:410 → token 剪枝 + 告警触发;
5. `apns-push-type` 与 body 不一致类错误为 0(上线前用 sandbox 端点矩阵验证 alert/liveactivity/background 三型)。

---

## 15. v0.3.0 增量:随时可批 + approval_closed + 云审批 LA(2026-10)

上游决策:审批等待窗默认 30min(旧 300s 回落)、锁屏 Live Activity 直接批准、
审批关闭事件收敛、通知携带主机身份供 App 路由。全部为 V=1 增量,旧 daemon/旧 App 双向兼容。

### 15.1 协议增量(`pkg/wire`)

- `Envelope.ExpiresAt`(approval_required 必带 = ts + daemon 等待窗,上限钳制 6h);
- 新事件 `approval_closed`:审批终态广播。`event_id = "close-" + approval_id` **确定性**,
  三条产生路径(relay 合成决策 / relay 清理循环过期 / daemon 自发取消)经 inbox 去重自然收敛;
- `Payload` 增主机路由字段:`hostname / host_ip / tmux_session / user / cwd`(App 收件箱点按 → 匹配 HostRecord → 直进 tmux);
- 新 `cloudapproval.go`:云审批 LA 推送体(`CloudApprovalAttributes`),push-to-start 的 start 事件带
  `attributes` + `attributes-type = "CloudApprovalAttributes"`(与 Xcode 端类型名逐字一致);
- 常量语义变化:`PendingTTLSeconds / APNSApprovalExpirySeconds` 降为**旧 daemon 回落值**,
  等待窗以 per-审批 `expires_at` 为准(`DefaultApprovalWaitSeconds = 1800` 供 Hook 引用)。

### 15.2 relay 行为增量

- **决策双通道**:WSS `decision` 与新 REST `POST /v1/decisions`(设备 Bearer)共路
  `Hub.ApplyDeviceDecision`——first-wins → 转发 daemon(离线待补发)→ 合成 `approval_closed` 广播。
  REST 通道服务 LA 按钮(App Intent 进程,App 被杀也能批)与 WSS 断连时的通知按钮回落;
- **approval_closed 投递**:同 `collapse-id "apv-<id>"` 的**替换推送**(无声、无打断级别、+60s 短过期),
  让已投递横幅「变脸」为 Approved/Denied/Missed/Answered at terminal——APNs 撤不回已投递 alert,
  替换是平台上限;锁屏干净退场靠云审批卡的 end 推送;
- **云审批 LA**(`sendCloudActivity`,与本地会话进度卡的 legacy LA 并存):
  - 会话级 token(App 前台起卡上报)→ update / end;
  - 无会话级 token 时,设备级 **push-to-start token**(新 REST `POST /v1/la-tokens {event:"push_start"}`,
    空 session_id)由 relay 发 start 起卡(iOS 17.2+,App 被杀也能起);
  - 410 剪枝同 legacy;审批范围推送豁免日配额(见 15.4);
- **清理循环合成 close**:`Store.Cleanup` 返回新过期 pending,主循环逐条合成 expired close
  (旧 daemon 不发 close 的兜底);daemon WSS 建连记 `Daemon.LastIP`(NAT 公网,仅路由提示)。

### 15.3 store schema v3(纯增量,免迁移)

`Daemon.LastIP`、`Device.PushToStartToken`(均 omitempty JSON,旧数据零值加载)。

### 15.4 新环境变量与回滚旋钮

| 变量 | 默认 | 说明 |
|---|---|---|
| `APNS_CATEGORY` | `DEVPILOT_APPROVAL` | 审批 category(拼写修正)。**存量 App 只注册旧串 `DEVPLOT_APPROVAL`,App 新版铺开前部署侧显式设旧值**,铺开后删行回归默认 |
| `APNS_QUESTION_CATEGORY` | `DEVPILOT_QUESTION` | 问题类(`payload.tool_name == "AskUserQuestion"`)通知 category:App 侧注册为**空动作**,点通知本体直达收件箱对应卡。**不要设成审批串**——审批串带 Approve/Deny 快捷钮,问题没有 yes/no 语义,误点就是替用户放行;存量 App 不认该串时 iOS 也不展示任何自定义动作,降级天然安全 |
| `APNS_RESOLVED_CATEGORY` | `DEVPILOT_RESOLVED` | 审批收场「替换通知」的 category,**不带动作**:审批已终结,横幅上再留 Approve/Deny 就是让用户点一个撒谎的按钮。存量 App 不认该串时 iOS 不展示任何自定义动作,降级同样安全 |
| `QUOTA_EXEMPT_APPROVAL_PUSHES` | `0`(v0.11 起;v0.3–v0.10 为 `1`) | **应急回滚开关**:置 1 时审批范围推送(approval alert + 云审批 LA)整体豁免 UTC 日配额。2026-12-04 起日配额改按「一次投递 = 1 单位」计量(见 §19),审批不再整体逃逸 |

速率闸豁免集追加 `approval_closed`(终态广播不能被饿死)。

### 15.5 兼容矩阵(已对代码核实)

- 旧 App:新字段 `decodeIfPresent` 忽略;`approval_closed` 走既有 upsert else 分支自动撤卡;
- 旧 daemon:无 `expires_at` → pending TTL/APNs 过期回落旧常量;不发 close → relay 清理循环兜底合成;
- 新 relay 先行上线(category 设旧值),CLI v0.3.0 与 App 随后,三方独立可回滚。

---

## 来源与依据

- 上游总设计:DevPilot 仓库 `Docs/DevPilot-Hook守护进程与推送中继设计.md`(§4 事件/§6 配对/§7 APNs 原理详解/§8 中继架构/§13 运维——本文为其 relay 部分的实现级展开)
- Apple:APNs HTTP/2 协议与应答码、.p8 token 鉴权、Live Activity 远程更新(同上游引用)
- Go 生态事实:net/http 原生 HTTP/2(ForceAttemptHTTP2)、crypto/ecdsa ES256、gorilla/websocket、bbolt/modernc sqlite 纯 Go、autocert
- 三仓库拆分决策:2026-10-18 用户拍板(daemon 与 relay 分仓)

## 16. 一审批一卡:投递语义(2026-11-23 定型)

> 背景:2026-11-23 真机——用户在锁屏点了两次 Approve,决策都到了 daemon,两张卡却
> 都停在 needsYou,通知中心还多出两条「Approved」。取证与因果链见 DevPilot 仓库
> `Docs/bugs/2026-11-23-点Approve卡不消失.md`;不变量见 `Docs/审批呈现面不变量.md`。

relay 侧四条规则(实现:`internal/deliver/deliverer.go`):

1. **卡只由 relay 起,一条审批一张卡**。新版 App 只上报审批级 LA token
   (`/v1/la-tokens` 带 `approval_id`,键 `device/@approval/<id>`);没有会话级
   token 的设备,`approval_required` **同步**发一次 push-to-start `start`,按 APNs
   **实际受理结果**决定是否回落 alert(受理即抑制)。旧实现经节流闭包、调用方只等
   `Throttle+100ms`,APNs 稍慢就判「没出卡」→ 卡和通知双份。
2. **`approval_closed` 给这张卡发 end**(`dismissal-date` 取过去时间 = 立即移除,
   Apple 文档),发完剪 token;`session_ended` 把该会话名下残留的审批卡一并收走。
3. **收场「替换通知」只发给该发的设备**:① 不是发起决策的那台设备(它点按动作时
   系统已移除原通知、App 已收卡;决策入口把 device id 作为 origin 传进来);
   ② 且这台设备**确实收到过**这条审批的 alert(进程内 `alerted` 表)——没发过
   alert 就没有横幅可「变脸」,照发等于凭空造一条「Approved」。例外:`expired`
   (用户错过)哪怕没发过 alert 也提醒。替换通知用无动作 category
   (`APNS_RESOLVED_CATEGORY`)。
4. **旧版 App 兼容**:只上报会话级 token(不带 `approval_id`)的设备继续走原
   「一会话一卡」路径(会话 token update/end、节流 latest-wins、收场分流),发版
   窗口内行为不变。两代 App 按 token 是否带 `approval_id` 分流,键空间互不相交。

content-state 增量(全部 omitempty,旧 App 忽略未知键):`tmuxSession/tmuxWindow/
tmuxPane/cwd/projectDir/hostIP/user/agent`——Answer at Terminal 的导航线索随卡走,
App 被 push-to-start 唤醒时收件箱里还没有这张卡。`payload` 增量:`tmux_pane`、
`project_dir`(hook 输入的 `cwd` 会跟随 agent 的 `cd`,项目根整会话不变)。

契约向量:`pkg/wire/testdata/cloud_approval_state.json`(Go 与 iOS
`TestsApp/Fixtures/Wire/` 同一份文件,各解码一遍)。

## 17. P2P 直连信令:p2p_signal(2026-12-01,Stage 2)

背景:ASC 5.4 整改后内嵌 Tailscale 退役,外网连自家 Mac 需要 P2P 打洞替代
(方案见 DevPilot 仓 `~/.claude/plans/apple-acs-5-4-…` 与尖刺台账
hook 仓 `Docs/direct-link-spike.md`,真机矩阵 GO)。relay 在其中只当**介绍人**:
转发信令 + 提供 STUN 探测,**永不承载终端流量**(官网既有承诺不变)。

信令通道:`p2p_signal` kind,Body 是不透明 JSON(hook `pkg/direct.Signal`,
两端各自解析),relay 永不读取。转发授权矩阵:
- app→daemon:`daemon_id` 必须等于连接自己的 daemon;`device_id` 由 relay
  **无条件盖章**为发送方设备(客户端自报值不可信);
- daemon→app:`device_id` 必须是该 daemon 的已绑定设备,否则丢弃。
纯转发:不落盘、不进 inbox/pending;对端离线直接丢弃,重试由发起方负责
(手机侧重试窗 / hook 常驻)。每连接令牌桶 20 条/10s。

能力位:`hello_ack.features`(加性字段,旧客户端忽略未知条目)——
`["direct", "stun=<公网地址>"]`。STUN responder(`internal/stun`,仅
Binding Request/Success)由 `STUN_LISTEN` 启用、`STUN_PUBLIC_ADDR` 广播;
二者都缺省关闭。deploy:compose 映射 3478/udp,安全组放行同端口。

降级矩阵:旧 relay(不认识 kind)= log-and-continue,信令静默丢弃;
旧 hook/hello_ack 无 `direct` = App 不启用直连。**不存在部分兼容状态**:
信令通了就整链可用,不通就如实报不可达。

## 18. HTTP 传输:WSS 退役(2026-12-04,Stage 1 已落)

WSS 上的十类用途核对结论:没有一项非 WebSocket 不可。App 侧整层连接管理
(重连风暴/backoff/就绪闸是历史上最多 bug 的层)随 Stage 1 退役;daemon 侧
在 Stage 2(2a 加法 → 2b 删除,闸门 = `devpilot_daemon_connections` 的 ws
transport 归零)。`/ws/*` 两条路由在 Stage 1 保留(旧版 App 兼容 + hook e2e
假 App 仍拨 `/ws/app`)。

### 18.1 新端点(Stage 1,relay v0.8)

| 端点 | 鉴权 | 契约 | 失败面 | 限流(每凭据身份) |
|---|---|---|---|---|
| `GET /v1/features` | device | `{"features":[…],"server_ts":N}`(=`hello_ack` 的 HTTP 等价物;契约向量 `testdata/http_contracts.json`) | 401/429 | 30/min |
| `POST /v1/rendezvous` | device | 请求体 = offer `P2PSignal`,**响应体 = answer**(挂起 12s;一请求一响应共四跳,时延与 WSS 持平、冷启动少 2 RTT) | 400 坏信封/跨 daemon;**409 `daemon_offline`**(Mac 不在线,即时回执——WSS 时代静默丢包手机白等 10s 的根治);409 `superseded`(同设备新 offer 顶槽);504 `answer_timeout` | 20/10s |
| `GET /v1/pending`(增强) | device | 原 `ResyncResult` + `Cache-Control: no-store`;节流 `TouchDevice`(60s)——在线副作用从 WSS 建连搬到对账请求 | 401/429 | 60/min |

`internal/rendezvous`:挂起槽注册表。槽键 = `device_id`(answer 的 msg_id 每次
new,不能当关联键);Close 幂等自摘槽;顶替在锁外收场。`onP2PSignal` 的
daemon→app 分支先 `Resolve`(完成挂起的 HTTP 请求),未命中回落 legacy WS 扇出。
Hub 与 Server **共用同一注册表实例**(main.go 装配)。

**banGuard 豁免 409/504**:会合的预期业务结果(Mac 停机重试/answer 慢)不得
计入 fail2ban——阈值 100 次/300s 对连续重试的直连很容易触顶。401/429 照旧计数。

### 18.2 App 侧新形态(Stage 1)

事件新鲜度 = 触发式对账(`GET /v1/pending?cursor=` 喂 `mergeResync`,游标/
墓碑/账本全复用)+ 前台兜底轮询:
- **主触发 = LA 接手/结束回调**(APNs 起卡受理后刻意不发 alert = 不变量 I1,
  前台 `willPresent` 不触发——审批事件只经 LA/APNs 通道,回调就是精确信号);
- 次触发:回前台、APNs didReceive、配对变更、网络恢复(NWPathMonitor);
- 15s(有待决)/30s(空闲) jitter 轮询兜底;失败退避 2→60s。
决策 REST 单路(`POST /v1/decisions`,relay 侧与旧 WS decision 共路 first-wins);
`cloudChannelOwnsApprovals` = 配对 && 聚合可达性 `.ok`(仅最近一次对账成功才
让本地审批卡让位——冷启动/在途/失败都归本地,2026-11-19 双卡案语义保留)。

### 18.3 兼容矩阵与发布顺序

| relay → 客户端 ↓ | ≤ v0.7 | v0.8(Stage 1) | v0.9(2a) | v0.10(2b) |
|---|---|---|---|---|
| App ≤ 旧(WS) | 全功能 | 全功能(WS 保留) | 全功能 | 降级:锁屏/REST 决策可用,前台收件箱停更 |
| App v0.8 | 审批可用;直连报 relayTooOld | 全功能 | 全功能 | 全功能 |
| hook ≤ v0.7(WS) | 全功能 | 全功能 | 全功能(WS 保留) | **不可用**(WAL 只进不出) |
| hook v0.9(HTTP) | — | — | 全功能 | 全功能 |

发布顺序:relay v0.8 部署 → 旧版 App 对新 relay 跑一遍审批(兼容证明)→
App v0.8 发版。2a 加端点不删旧路 → hook 升级(cask)→ `transport="ws"` 指标
归零 → 2b 删 `/ws/*`、Hub、`coder/websocket` 依赖、Caddy `flush_interval -1`
(长轮询一次性写完,不再需要)。

### 18.4 daemon 端点(Stage 2a,relay v0.9)

| 端点 | 契约 | 失败面 | 限流(每 daemon) |
|---|---|---|---|
| `POST /v1/events` | `{"events":[Envelope…]}` ≤100 条;**独立 body 帽 1MiB**(全局 64KiB 装不下批量);响应 `{"acks":[Ack…]}` 同序 | 400 坏 JSON/空批;413 超批量;401;429。逐条 ack:accepted / rejected(坏 envelope / 跨 daemon / 配额) | 240/min |
| `GET /v1/daemon/wait?timeout=` | 长轮询:`{"server_ts","features","decisions[]","signals[]"}` 一次拿全;空载挂起到超时 **204**;timeout 钳 [1,25]s | 401;429 | 200/min |
| `POST /v1/daemon/acks` | `{"acks":[{"approval_id","status"}]}` → 204 | 401;429 | 120/min |
| `POST /v1/signal` | hook answer(= WSS p2p_signal daemon→app 同款授权:目标须已绑定设备) | 400 坏信封/跨 daemon;403 未绑定;401;429;202 = 受理无投递(无挂起会合且无 WS App,与 WSS 静默丢弃对齐,hook 不重试 answer) | 60/min |

处理管线:events 逐条走 `Hub.Ingest`——**与 WSS onEvent 共用**(配额 →
AppendInbox → pending/close 状态机 → WS App 扇出 + APNs);wait = replayDecisions
(UndeliveredDecisions) + 信令队列一次取走;acks = MarkDecisionDelivered 批量。

在途状态(`internal/wss` hub 扩展):
- presence = WS 连接 **或** 挂起 wait + 5s 宽限;`devpilot_daemon_http_presence`
  指标随时反映(2b 发版闸门 = 它与 `devpilot_daemon_connections` 此消彼长);
- 每 daemon 一挂起,新 wait 顶旧(旧请求空收集 → 204);decision 落地/信令入队
  即 `WakeDaemon`;
- SignalToDaemon 路由:WS 连接优先 → HTTP 队列(容量 32,满丢最旧)→ 离线。

关停:`http.Server.RegisterOnShutdown(hub.DrainWaits)`——25s 挂起窗不吃
Shutdown 的 10s 预算。

**hook 侧纪律(2a 同批)**:日志短语逐字保留(排障手册 grep):`connected to
relay` / `relay connection lost, reconnecting soon` / `received decision from
phone`;OnFeatures 每连接周期去重(wait 每轮随行 features,不去重会每 25s 重启
一次 STUN 保活循环);`/v1/events` 404 → LastError 固定话术 "relay does not
support HTTP transport (needs relay >= v0.9)",doctor 能力探针同理。

**遥测三类停报(2026-12-04 拍板,hook 侧)**:session_started / tool_running /
tool_finished 在 gateway 出口(WAL 之前)过滤——全链路无消费者(App 卡面/决策面
忽略、APNs 不推),对账时代每次同步被白拉一遍。approval_required / approval_closed
(终端已答对账载体,I4)/ task_complete / session_ended 照常上报;闸门模式的
PreToolUse 审批走 approval_required 不受影响;适配器层照常产出(适配器语义
测试不动)。

### 18.5 2b 已落（v0.10，2026-12-04）

`/ws/*`、internal/wss（hub/handlers/limiter）、coder/websocket 依赖、
Caddy `flush_interval -1` 全部删除。审批状态机迁入 `internal/approval`
（Ingest/决策/合成 close/APNs 扇出/迟到 token 补发）；daemon 在途状态迁入
`internal/daemonlink`（长轮询挂起/在场/信令队列；吊销 = DropDaemon 排空，
不再有「踢线」概念）。事件扇出面收窄为 APNs + 对账拉取（`GET /v1/pending`）。
wire 删 WS-only kind（Hello/HelloAck/Ping/Pong/Resync/LAToken/LATokenAck、
Role）与对应向量；ResyncResult/decision/ack/event/p2p_signal 保留。
指标：`devpilot_daemon_connections` 语义 = 在场 daemon 数（HTTP 长轮询），
与 `devpilot_daemon_http_presence` 同源双发；`app_connections` 删除。
App 事件面 = APNs（起卡/横幅）+ 前台对账轮询；决策 REST 单路。
已知取舍：HTTP daemon 离线检测最坏 ~30s（挂起窗 + 宽限），停 hook 后直连
的「离线」判定比 WS 时代慢。

## 19. 日配额计量与超限提示(2026-12-04 定型,v0.11)

> 背景:2026-12-04 排查发现免费档 10 条/日名存实亡——`QUOTA_EXEMPT_APPROVAL_PUSHES=1`
> (代码默认也是 true)把审批 alert + 云审批 LA 全部豁免,而 hook 又已在 gateway
> 出口停报三类遥测(§18.4),线上实际只剩 task_complete 在扣配额。直接关豁免会
> 引入两个回归:① 起卡 + 收卡两次 push 各扣 1 条,10 条只够 5 次审批;② 第 10 条
> 用来起卡后,收场 end 推送撞第 11 条被拦 = 锁屏僵尸卡(不变量 I4)。本节是
> 三项拍板的落地:审批计入 10 条 + 超限提示 + 文案对齐 3,000/day。

### 19.1 计量口径:一次投递 = 1 单位

计量单位从「每条 APNs 请求」改为「一次投递(event × device)」。`Deliverer.NotifyResolved`
入口构造 `pushBudget`(互斥保护,节流闭包在别的 goroutine 上执行),贯通本次投递的
全部推送腿(云审批卡 / alert / 遗留 LA):**第一次真正发往 APNs 的推送**结算 1 个
单位,同一次投递的后续推送共用;被拒后后续腿短路,指标/日志/提示只出一份。

| 场景 | 旧行为(v0.10) | 新行为(v0.11) |
|---|---|---|
| 起卡被配额拦 → 回落 alert | 再撞一次闸,拒绝指标 ×2 | 一次拒绝,回落短路 |
| 起卡扣掉第 10 条 → APNs 410 → 回落 alert | 撞第 11 条被拦,**无卡无通知**(I1 破) | 回落 ride 已扣单位,alert 送达 |
| task_complete:alert + 云 end + 遗留 LA | 最多扣 3 条 | 扣 1 条 |
| 多设备 daemon | — | 每台设备各扣 1 单位(与「用户收到的条数」口径一致) |

### 19.2 豁免判定(budgetFor 优先级)

1. **收场范围无条件豁免**:`approval_closed`(审批卡 end / 替换通知)与
   `session_ended`(残留卡安全网收场)永不计数、永不拦截——超限不能让已出
   锁屏的卡收不走(不变量 I4),也不能挡住 expired 的「Missed approval」提醒。
   注意 v0.10 的豁免集只含 approval_required/closed,session_ended 当时**在扣
   配额**——本版修正。
2. 无配额引擎(自建单用户)豁免。
3. 应急开关 `QUOTA_EXEMPT_APPROVAL_PUSHES=1` 时 `approvalScoped`
   (approval_required/closed)豁免——v0.10 旧行为,默认已关。
4. 其余(approval_required 起卡/alert、task_complete、遥测 LA)按配额结算;
   日限额 0 由 `AllowPush` 自身放行。

### 19.3 超限提示(QUOTA_EXHAUSTED_NOTICE,默认开)

免费档 daemon 同 UTC 日首次触顶时,对该设备发一条一次性 alert 提示:
标题 `Daily push limit reached`,正文说明免费额度与 UTC 零点恢复时间,点击直达
App 付费墙。规格:

- 名额按 daemon 认领(`quota.Engine.ClaimExhaustedNotice`,同日仅一次,跨日自动
  复位);传输失败/410 剪 token 时 `ReleaseExhaustedNotice` 释放,同日可补发;
- 发送不经 `push()`——提示不占配额、不递归;collapse-id `quota-<utc_day>`
  (引擎重启后设备侧同日仍折叠);category `DEVPILOT_QUOTA`(空动作,可
  `APNS_QUOTA_CATEGORY` 覆盖);
- **载荷不带 approval_id / event_id**,且无打断级别——它永不成审批面
  (不变量 I1/I2);旧 App 收到即无分支命中,安全忽略;
- Pro / 无 alert token / 自建(limit=0 或无引擎)不发。

### 19.4 配额快照(加性字段)

`GET /v1/pending` 的 `ResyncResult` 新增 `quota: {used, limit, reset_at}`
(`omitempty`):配额引擎在场且该 daemon 档位日闸开启时附带,App 据此展示当日
用量/触顶与升级入口;自建(无引擎或 limit=0)整个字段缺席,客户端零感知。
契约向量 `pkg/wire/testdata/vectors/resync_result_quota.json`(与 iOS
`TestsApp/Fixtures/Wire/` 逐字节同步);旧 `resync_result.json` 验证无该字段
的兼容解码。

### 19.6 档位收据闸加固(2026-12-06,v0.14)

- **账单宽限期**:验签器解析 JWS payload 的 `gracePeriodExpiresDate`,
  `expiresDate` 已过但宽限未过 → 放行(`outcome=verified,reason=grace`)。
  Apple 语义下宽限期内用户仍 entitled,拒绝会把付费用户降进免费 10 条/日。
  该键非宽限期恒为 null(2026-12-06 实测),不放大过期收据的有效期;仅在
  App Store Connect 开启 Billing Grace Period 时才有实际影响。
- **422 不连坐 token**:`/v1/devices/token` 升 pro 被拒时 APNs token 与
  `apns_env` 先行落库,422 body 带 `reason` 细分类;`banGuard` 对 422 豁免。
- **`tier` 下发**:`ResyncResult.Tier`(`omitempty`,v0.14+),quota 引擎在场
  恒附带、不受日闸开关约束——App 据此识别「本地 Pro × 服务端 free」并出
  修复横幅。向量 `resync_result_tier_pro.json`(`resync_result_quota.json`
  保持「quota 有 tier 无」形状,钉新 App × 旧 relay 兼容)。
- **观测**:`devpilot_pro_receipt_total{reason,outcome}`;收据 WARN 带
  `reason` + `daemon_id/device_id/path`。告警:`outcome="rejected"` 且
  `reason="environment"` 持续上升 = 环境白名单误伤真实购买。
- **Xcode 本地 StoreKit Testing 收据(2026-12-06 实测解码)**:header
  `kid=Apple_Xcode_Key`,x5c 仅 1 张自签证书(`CN=StoreKit Testing in Xcode`),
  payload `environment=Xcode`——验签器在「x5c 链过短」处即拒,落
  `reason=malformed`(不是 chain/environment)。开发者在 Xcode 内购买的 Pro
  被官方 relay 判 free 属设计使然;真沙盒验收用 App 的 `DevPilot-Sandbox`
  scheme。

### 19.5 部署注意

- 存量部署 `.env` 若仍钉 `QUOTA_EXEMPT_APPROVAL_PUSHES=1`,改 0(或删行)必须与
  镜像升 0.11 **同一次 `docker compose up -d`**——先改 env 后升镜像会让旧二进制
  按 v0.10 语义给 session_ended 计数(v0.10 豁免集没有它,瞬态 I4 风险)。
- 回滚旋钮:`QUOTA_EXEMPT_APPROVAL_PUSHES=1`(恢复审批全免)或
  `QUOTA_EXHAUSTED_NOTICE=0`(仅静音提示)。
- 新 App / 旧 relay 混跑安全:旧 relay 不回 quota 字段,新 App 静默不展示;
  旧 App / 新 relay 混跑安全:quota 字段与 DEVPILOT_QUOTA category 被忽略。

## 20. 云主机公网 IP:`payload.public_ip`(2026-12-05 定型,v0.12)

EC2 等云服务器的网卡上只有 VPC 私有地址(公网 IP 是 Internet Gateway 的 1:1 NAT,
不出现在任何网卡),`payload.host_ip` 在云上是 172.31.x 一类不可路由地址,App 收件箱
按 IP 匹配不上、拨号必败。新增加性字段 `Payload.PublicIP`(json `public_ip`)。

- **口径**:「可入站到达本机」的公网 IPv4。来源只有权威渠道——网卡直绑公网
  (GCP/DO/Hetzner 等)或云实例元数据(hook v1 只做 AWS IMDS,`local-ipv4` 自证)。
  **不用** relay 观测 IP(`Daemon.LastIP` 是出口观测)或 STUN 映射地址:那是出口地址,
  NAT 网关 EIP / 路由器 WAN 口 / 代理出口都不是这台机器。
- **平台闸**:hook 在 darwin 上整体跳过公网探测——Mac 一律只报内网地址(拍板:
  远程到 Mac 走 Direct Link 打洞,不需要公网 IP)。
- **LA 随卡走**:`CloudApprovalState.PublicIP`(json `publicIP`,omitempty)——锁屏卡
  「Answer at Terminal」在收件箱没这张卡时只靠随卡线索路由。契约向量
  `testdata/vectors/event_approval_required_cloud.json` + `cloud_approval_state.json`
  的 `needs_you_cloud_host` case,与 iOS `TestsApp/Fixtures/Wire/` 逐字节同步。
- **兼容**:加性字段,旧 daemon 不发、旧 relay 解码丢弃(落库走结构体重序列化,
  所以**旧 relay 必须先升**)、旧 App 忽略;发布序 apns tag → hook bump → relay 部署 → App。

## 21. 配对握手携带主机线索(2026-12-05 定型,v0.13)

配对成功后 App 弹「Add host?」,表单里能自动填的只有一个机器**展示名**,还被当成
地址填进 Host 字段——云服务器上是不可路由的内部主机名(`ip-172-31-42-119`),用户
必须手动改成公网 IP。根因是配对握手这条链路上从来没有地址信息。

- **协议**:`POST /v1/pairing/sessions` 增加性字段 `host_ip / public_ip / hostname /
  user`(daemon 自报);`POST /v1/pair` 响应带回。旧 hook 不发即空,旧 App 忽略。
- **存储**:线索挂在 `PairingSession` 上,**不进 `Daemon` 记录**——只在兑换那一刻有
  用,没必要长存并进 admin 全库快照。`store.Pair` 改为四返回值(多一个
  `*PairingHostHints`):配对码在事务里一次性焚毁,线索只能同事务带出。
- **校验**(`server.handlePairingSession`):新 daemon_id 建会话免鉴权,线索形状必须
  严格——两个 IP 用 `ipv4Literal`(只收 IPv4 字面量,拒主机名/IPv6/端口/掩码),
  hostname/user 仿展示名 `truncateRunes`。不合规则的值**静默丢弃**而非拒绝会话:
  线索是尽力而为的预填依据,坏值不该让配对失败。
- **安全口径**:地址是 daemon **自报**的,relay 只验形状不保证可达;App 会把用户密码
  发往该地址的 sshd,所以 App 侧落档前还要再验一次 IP 字面量。
- **判重由 App 负责**(relay 不参与):只有强证据(`pairedDaemonID` 相等或 `public_ip`
  精确命中)才静默跳过;内网 IP / 历史地址 / 主机名只算弱证据,照常进表单——漏判只是
  多看一次表单,误判是绑错机器。
- `omitempty` 对结构体值无效,`HostHints` 用指针:值类型会让旧 hook 的会话也序列化出
  `"host_hints":{}`。
