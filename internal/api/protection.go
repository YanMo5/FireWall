package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/crossguard/crossguard/internal/compliance"
)

// protectionModule is one page in the operations console. The 23 checklist items
// are the canonical set: every protection the product claims (or explicitly does
// not claim) has exactly one module, and no module can be "confirmed" into
// existence when its automated status is external/unknown/off.
type protectionModule struct {
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	Category         string            `json:"category"`
	CategoryName     string            `json:"categoryName"`
	Status           compliance.Status `json:"status"`
	Evidence         string            `json:"evidence"`
	Action           string            `json:"action,omitempty"`
	ManualRequired   bool              `json:"manualRequired"`
	ActionRequired   bool              `json:"actionRequired"`
	Verification     string            `json:"verification"`
	VerificationNote string            `json:"verificationNote,omitempty"`
	VerifiedAt       *time.Time        `json:"verifiedAt,omitempty"`
	ExpiresAt        *time.Time        `json:"expiresAt,omitempty"`
	VerifiedBy       string            `json:"verifiedBy,omitempty"`
	EvidenceHash     string            `json:"evidenceHash"`
}

// protectionVerificationView is what the console shows for one review row.
type protectionVerificationView struct {
	Decision  VerificationDecision `json:"decision"`
	Note      string               `json:"note"`
	ActorName string               `json:"actorUsername"`
	CreatedAt time.Time            `json:"createdAt"`
	ExpiresAt time.Time            `json:"expiresAt"`
	Stale     bool                 `json:"stale"`
	Reason    string               `json:"staleReason,omitempty"`
}

type protectionCheck struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Manual bool   `json:"manual"`
}

type protectionReport struct {
	At      string             `json:"at"`
	Modules []protectionModule `json:"modules"`
	Summary protectionSummary  `json:"summary"`
}

type protectionSummary struct {
	Modules         int `json:"modules"`
	Enforced        int `json:"enforced"`
	Partial         int `json:"partial"`
	Off             int `json:"off"`
	External        int `json:"external"`
	Unknown         int `json:"unknown"`
	ManualPending   int `json:"manualPending"`
	ManualConfirmed int `json:"manualConfirmed"`
	ManualStale     int `json:"manualStale"`
	ManualRejected  int `json:"manualRejected"`
	ActionRequired  int `json:"actionRequired"`
}

type protectionDetail struct {
	protectionModule
	Checks  []protectionCheck            `json:"checks"`
	History []protectionVerificationView `json:"history"`
}

func protectionCategoryName(cat string) string {
	switch cat {
	case compliance.CategoryAccess:
		return "访问控制"
	case compliance.CategoryAttack:
		return "攻击防护"
	case compliance.CategoryL7:
		return "应用层与威胁"
	case compliance.CategoryEgress:
		return "出向与内网"
	case compliance.CategoryOps:
		return "运维管理"
	default:
		return cat
	}
}

var protectionChecks = map[string][]protectionCheck{
	"1": {
		{"default-deny", "默认动作是拒绝", "逐份检查已应用策略的 spec.defaultAction=deny；任何 allow 都必须是显式规则。", false},
		{"deny-test", "未放行端口实测", "从另一台主机访问一个未声明的端口，确认超时/拒绝，并能在日志中看到判定。", true},
		{"allow-any", "不存在 port=any 放行", "用规则审计页搜索入向 allow 的 port=any；命中即回退策略。", false},
	},
	"2": {
		{"service-list", "服务目录与真实监听一致", "在主机上对比 ss -lntup 与 spec.services；多出的监听必须解释或关闭。", true},
		{"public-db", "数据库/缓存不公网", "3306/5432/6379/27017 等不得 allowFrom=any；仅内网或堡垒机。", false},
		{"port-scan", "外部端口扫描复核", "从外部网段做一次全端口扫描，确认只有声明的端口可达。", true},
	},
	"3": {
		{"mgmt-source", "管理端来源白名单", "管理端口 allowFrom 只含管理网/堡垒机，不含 any。", false},
		{"outside-test", "从白名单外实测", "从非管理网访问管理端口，确认被拒绝且审计记录来源。", true},
		{"geo", "地域控制的边界", "GeoIP/地域封禁不在包过滤层；若需要，确认边界设备已启用并人工复核规则。", true},
	},
	"4": {
		{"conntrack", "established/related 放行", "确认状态化规则存在；不要把 established 写成无条件 allow。", false},
		{"invalid", "invalid 状态丢弃", "确认 invalidDrop 开启，且 ct state invalid drop 在候选规则集中。", false},
		{"fragment", "分片/异常重组", "用分片扫描工具验证分片包不会绕过规则；必要时在边界丢弃。", true},
	},
	"5": {
		{"zero-hit", "0 命中规则复核", "打开规则审计页；每条 0 命中规则都要有保留理由或删除工单。", true},
		{"change", "变更记录", "每次规则增删都有变更单/工单号，并与审计链中的 apply 记录对应。", true},
		{"priority", "优先级与冲突", "确认没有会被更宽规则遮蔽的 deny；抽样验证最具体的规则优先。", false},
	},
	"6": {
		{"source-rate", "按源新建速率", "确认 sourceRatePerSecond/sourceBurst 生效；用 nmap 从单源扫描验证被抑制。", true},
		{"brute", "暴破封禁联动", "确认 bruteForce 端口覆盖 SSH/RDP；失败尝试达到阈值后集合中出现来源。", true},
		{"baseline", "扫描基线与告警", "记录一次正常扫描的误报率；若业务扫描器被误封，加入白名单而不是关闭限速。", true},
	},
	"7": {
		{"syn", "SYN 上限", "确认 synRatePerSecond/synBurst 生效；压测时观察 SYN 丢弃而不只是 CPU。", true},
		{"icmp-udp", "ICMP/UDP 上限", "确认 ICMP 与 UDP 速率上限开启；DNS/NTP 放大攻击要有上游清洗。", true},
		{"upstream", "上游清洗与容量", "主机侧限速不能替代上游 DDoS 清洗；确认带宽、清洗阈值与联系人。", true},
	},
	"8": {
		{"http-rate", "HTTP(S) 每源速率", "确认 80/443 的 httpRatePerSecond 生效；用压测工具验证限速而非仅告警。", true},
		{"conn-limit", "每源并发上限", "确认 sourceMaxConns 生效；慢连接场景要验证不会耗尽连接表。", true},
		{"cc-test", "CC 场景复验", "模拟高频请求，确认限速/封禁触发且正常用户不受影响；应用层 CC 仍需 WAF/网关。", true},
	},
	"9": {
		{"enabled", "暴破封禁开启", "确认 bruteForce.enabled=true 且 ports 覆盖对外认证端口。", false},
		{"threshold", "阈值与封禁时长", "每源每分钟阈值、封禁秒数、集合上限必须写入变更记录；复核是否适合当前业务。", true},
		{"ssh-test", "失败登录实测", "从测试源连续失败登录，确认来源进入封禁集合，超时后自动释放。", true},
	},
	"10": {
		{"invalid-drop", "invalid 状态丢弃", "确认 invalidDrop 开启；候选规则集中存在 invalid drop。", false},
		{"malformed", "畸形 TCP 标志", "确认 malformedDrop 开启；用 hping/nmap 发送空标志、FIN+SYN 验证丢弃。", true},
		{"fuzz", "异常包抽样", "用 scapy/hping 抽样异常包，确认没有绕过 allow 规则或导致数据面崩溃。", true},
	},
	"11": {
		{"sensor", "IPS/IDS 串联或镜像", "确认传感器部署位置、inline/镜像模式与失联策略（fail-open 还是 fail-closed）。", true},
		{"signature", "特征库更新", "确认特征库更新时间、订阅来源与回滚方式；过期特征库不能算有效防护。", true},
		{"block-test", "告警与阻断实测", "用无害测试特征验证告警、阻断、日志外送三条链路都通。", true},
	},
	"12": {
		{"owasp", "OWASP 基础用例", "用 SQLi/XSS/路径遍历的无害 payload 验证 WAF 拦截与误报。", true},
		{"rules", "规则集与更新", "确认规则集来源、版本、更新窗口；虚拟补丁不能替代代码修复。", true},
		{"bypass", "绕过与误报复核", "抽样业务请求确认不被误拦；检查编码/分块传输绕过。", true},
	},
	"13": {
		{"classify", "应用识别覆盖", "确认关键业务协议/应用能被识别；未知应用默认策略是什么。", true},
		{"unknown", "未知应用处置", "未知应用应默认拒绝或限速，而不是放行；记录例外。", true},
		{"update", "指纹库更新", "确认应用指纹库版本与更新责任人。", true},
	},
	"14": {
		{"eicar", "EICAR 无害测试", "用 EICAR 测试文件验证 AV 检测、隔离与告警链路。", true},
		{"update", "病毒库更新", "确认病毒库版本、更新频率与离线回退。", true},
		{"quarantine", "隔离与恢复", "确认隔离区权限、恢复流程与误隔离处理。", true},
	},
	"15": {
		{"egress-deny", "出向默认拒绝", "确认出向 defaultAction=deny；受感染主机不能自由外联。", false},
		{"ti", "威胁情报接入", "确认 C2 情报源、更新频率、命中后的阻断/告警动作。", true},
		{"dns", "DNS/DoH 外联", "检查 DNS、DoH、代理隧道等常见 C2 通道是否在出向白名单内被例外放行。", true},
	},
	"16": {
		{"default", "出向默认拒绝", "确认 output 链默认拒绝，且没有隐式 allow。", false},
		{"allowlist", "最小出向白名单", "逐条核对出向 allow 的目标/端口/用途；无用途的规则删除。", true},
		{"test", "出向实测", "从主机访问一个未放行目标，确认被拒绝并有日志。", true},
	},
	"17": {
		{"ports", "高危端口出向", "确认 25/445/3389/23/21 没有被 any 目标放行。", false},
		{"test", "高危协议实测", "从测试主机尝试这些端口，确认拒绝；业务确需时收窄目标并记录。", true},
		{"mail", "邮件与文件共享", "SMTP/SMB 的例外必须有业务负责人和有效期。", true},
	},
	"18": {
		{"segmentation", "内网分段", "确认 VLAN/子网之间的策略由防火墙或交换机 ACL 强制执行。", true},
		{"east-west", "东西向实测", "从一台业务机访问另一台非授权业务机，确认被拒绝。", true},
		{"flat", "扁平网络例外", "若仍为扁平网络，记录为已接受风险并给出整改计划。", true},
	},
	"19": {
		{"tls", "TLS 下限", "确认管理面 TLS 1.3；证书有效期与续期责任人明确。", false},
		{"mtls", "mTLS/管理网", "确认 -client-ca 或管理 VLAN/堡垒机限制；管理面不得公网可达。", true},
		{"public", "公网暴露复核", "从公网扫描管理端口，确认不可达。", true},
	},
	"20": {
		{"mfa", "MFA 已接线", "确认 TOTP/WebAuthn 校验器真实接线，而不是只有接口。", true},
		{"lockout", "登录制动", "确认失败阈值/锁定时长，且不会锁死唯一管理员。", false},
		{"rbac", "RBAC 最小权限", "逐个账号复核角色；离职/临时账号及时禁用。", true},
	},
	"21": {
		{"chain", "审计链校验", "确认 /api/v1/audit/verify ok=true；链断裂先停用管理面写入并取证。", false},
		{"siem", "SIEM 收件", "确认 syslog/CEF 在 SIEM 可查询，时间同步，留存≥6 个月。", true},
		{"retention", "留存与防篡改", "确认本地链、远端留存、访问控制与防删除。", true},
	},
	"22": {
		{"failover", "故障切换演练", "执行一次管理面/数据面切换，记录 RTO/RPO 与会话/策略一致性。", true},
		{"split-brain", "脑裂与回切", "确认双机心跳、仲裁、回切策略；避免两边同时写。", true},
		{"lb", "负载均衡健康检查", "确认 VIP/健康检查指向真实管理面，探针失败会摘除。", true},
	},
	"23": {
		{"backup", "备份可恢复", "用 serverfw backup 产物做一次异机恢复演练，校验审计链。", true},
		{"change", "变更管理", "确认变更单、审批、回滚包、维护窗口与通知。", true},
		{"offline", "离线副本", "确认备份离线/异地保存，权限 0600，保留周期明确。", true},
	},
}

func evidenceHash(item compliance.Item) string {
	sum := sha256.Sum256([]byte(item.ID + "|" + string(item.Status) + "|" + item.Evidence + "|" + item.Action))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func moduleVerificationState(item compliance.Item, latest *Verification, now time.Time) string {
	if item.Status == compliance.StatusOff {
		return "action_required"
	}
	if latest != nil {
		if latest.EvidenceHash != evidenceHash(item) || !now.Before(latest.ExpiresAt) {
			return "stale"
		}
		if latest.Decision == VerificationConfirmed {
			return "confirmed"
		}
		return "rejected"
	}
	if item.Status == compliance.StatusExternal || item.Status == compliance.StatusPartial || item.Status == compliance.StatusUnknown {
		return "pending"
	}
	return "auto"
}

func (s *Server) buildProtectionReport(ctx context.Context) (protectionReport, error) {
	baseline, err := s.buildBaselineReport(ctx)
	if err != nil {
		return protectionReport{}, err
	}
	vers, err := s.store.ListVerifications(ctx, "")
	if err != nil {
		return protectionReport{}, err
	}
	now := s.now()
	mods := buildProtectionModules(baseline.Items, vers, now)
	return protectionReport{
		At:      now.UTC().Format(time.RFC3339Nano),
		Modules: mods,
		Summary: summarizeProtection(mods),
	}, nil
}

// buildProtectionModules is shared with the ops summary so a five-second poll
// does not evaluate the baseline twice.
func buildProtectionModules(items []compliance.Item, vers []Verification, now time.Time) []protectionModule {
	latest := make(map[string]*Verification, len(vers))
	for i := range vers {
		if _, ok := latest[vers[i].ModuleID]; !ok {
			latest[vers[i].ModuleID] = &vers[i]
		}
	}
	out := make([]protectionModule, 0, len(items))
	for _, item := range items {
		v := latest[item.ID]
		m := protectionModule{
			ID: item.ID, Name: item.Name, Category: item.Category,
			CategoryName: protectionCategoryName(item.Category),
			Status:       item.Status, Evidence: item.Evidence, Action: item.Action,
			ManualRequired: item.Status == compliance.StatusExternal || item.Status == compliance.StatusPartial || item.Status == compliance.StatusUnknown,
			ActionRequired: item.Status == compliance.StatusOff,
			Verification:   moduleVerificationState(item, v, now), EvidenceHash: evidenceHash(item),
		}
		if v != nil {
			m.VerificationNote = v.Note
			m.VerifiedBy = v.ActorName
			at := v.CreatedAt
			exp := v.ExpiresAt
			m.VerifiedAt = &at
			m.ExpiresAt = &exp
		}
		out = append(out, m)
	}
	return out
}

func summarizeProtection(mods []protectionModule) protectionSummary {
	sum := protectionSummary{Modules: len(mods)}
	for _, m := range mods {
		switch m.Status {
		case compliance.StatusEnforced:
			sum.Enforced++
		case compliance.StatusPartial:
			sum.Partial++
		case compliance.StatusOff:
			sum.Off++
		case compliance.StatusExternal:
			sum.External++
		case compliance.StatusUnknown:
			sum.Unknown++
		}
		switch m.Verification {
		case "pending":
			sum.ManualPending++
		case "confirmed":
			sum.ManualConfirmed++
		case "stale":
			sum.ManualStale++
		case "rejected":
			sum.ManualRejected++
		case "action_required":
			sum.ActionRequired++
		}
	}
	return sum
}

func (s *Server) buildProtectionDetail(ctx context.Context, id string) (protectionDetail, error) {
	rep, err := s.buildProtectionReport(ctx)
	if err != nil {
		return protectionDetail{}, err
	}
	var found *protectionModule
	for i := range rep.Modules {
		if rep.Modules[i].ID == id {
			found = &rep.Modules[i]
			break
		}
	}
	if found == nil {
		return protectionDetail{}, fmt.Errorf("%w: protection module %q", ErrNotFound, id)
	}
	checks := protectionChecks[id]
	if checks == nil {
		checks = []protectionCheck{{"review", "人工复核", "确认该模块的证据与整改动作仍然成立。", true}}
	}
	vers, err := s.store.ListVerifications(ctx, id)
	if err != nil {
		return protectionDetail{}, err
	}
	now := s.now()
	hist := make([]protectionVerificationView, 0, len(vers))
	for _, v := range vers {
		view := protectionVerificationView{
			Decision: v.Decision, Note: v.Note, ActorName: v.ActorName,
			CreatedAt: v.CreatedAt, ExpiresAt: v.ExpiresAt,
		}
		if v.EvidenceHash != found.EvidenceHash {
			view.Stale = true
			view.Reason = "复核后证据已变化，需要重新确认"
		} else if !now.Before(v.ExpiresAt) {
			view.Stale = true
			view.Reason = "复核已过期"
		}
		hist = append(hist, view)
	}
	return protectionDetail{protectionModule: *found, Checks: checks, History: hist}, nil
}

func manualQueue(mods []protectionModule) []protectionModule {
	out := make([]protectionModule, 0)
	for _, m := range mods {
		switch m.Verification {
		case "pending", "stale", "rejected", "action_required":
			out = append(out, m)
		}
	}
	return out
}

func moduleSortKey(id string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(id))
	return n
}
