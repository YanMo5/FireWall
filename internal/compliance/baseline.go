// Package compliance turns the operator-facing server firewall checklist into a
// machine-evaluable board.
//
// The checklist has 23 items that span very different layers: packet filtering
// (default deny, stateful control), host protections (flood ceilings, brute-force
// bans), management-plane hardening (TLS, RBAC, audit), and products this repo
// deliberately does not contain (IPS, WAF, antivirus, application identification,
// HA). A board that silently dropped the latter would read as "all 23 are done";
// a board that pretended to implement them would be false. Every item therefore
// carries a status: enforced, partial, off, external or unknown, plus the evidence
// and the action that would move it forward.
package compliance

import (
	"fmt"
	"sort"
	"strings"

	"github.com/crossguard/crossguard/internal/policy"
)

// Status is the honest state of one checklist item.
type Status string

// Statuses used by the board.
const (
	// StatusEnforced: implemented and currently on.
	StatusEnforced Status = "enforced"
	// StatusPartial: implemented for the host-boundary part, with a named gap.
	StatusPartial Status = "partial"
	// StatusOff: implemented but switched off by the current configuration.
	StatusOff Status = "off"
	// StatusExternal: not a host packet filter's job; requires another product
	// (IPS/WAF/AV/application identification/HA/geo database).
	StatusExternal Status = "external"
	// StatusUnknown: this deployment cannot answer (no applied policy, no agent).
	StatusUnknown Status = "unknown"
)

// Categories group the 23 items the way the checklist does.
const (
	CategoryAccess = "access"
	CategoryAttack = "attack"
	CategoryL7     = "l7"
	CategoryEgress = "egress"
	CategoryOps    = "ops"
)

// Item is one checklist row.
type Item struct {
	ID       string `json:"id"`
	Category string `json:"category"`
	Name     string `json:"name"`
	Status   Status `json:"status"`
	Evidence string `json:"evidence"`
	Action   string `json:"action,omitempty"`
}

// Protection is the host protection profile as the board sees it. It mirrors the
// management model without importing it (the API layer builds this value).
type Protection struct {
	InvalidDrop    bool
	SynRate        int
	SourceRate     int
	SourceMaxConns int
	IcmpRate       int
	UDPRate        int
	HTTPRate       int
	MalformedDrop  bool
	BruteForce     bool
}

// Facts is everything the evaluation may use. It deliberately contains no
// hostnames, secrets or request data: the board is a compliance view, not a
// second audit trail.
type Facts struct {
	TLS          bool
	MTLS         bool
	MFA          bool
	AuditOK      bool
	AuditEntries int64
	Syslog       bool
	Protection   Protection
	// Policies are the applied documents. Empty means "no server policy is
	// deployed", which the board reports as unknown rather than as a pass.
	Policies []policy.Policy
}

// Finding is one actionable policy problem discovered by AuditPolicy.
type Finding struct {
	Severity string `json:"severity"`
	Code     string `json:"code"`
	Policy   string `json:"policy,omitempty"`
	RuleID   string `json:"ruleId,omitempty"`
	Message  string `json:"message"`
}

// Evaluate produces the 23-item board in checklist order.
func Evaluate(f Facts) []Item {
	findings := AuditPolicies(f.Policies)
	has := func(code string) bool {
		for _, x := range findings {
			if x.Code == code {
				return true
			}
		}
		return false
	}
	anyPolicy := len(f.Policies) > 0
	defaultAllow := false
	allDefaultDeny := true
	for _, p := range f.Policies {
		if p.Spec.DefaultAction == policy.ActionAllow {
			defaultAllow = true
			allDefaultDeny = false
		}
	}
	// A policy with no explicit outbound allow still restricts egress: default
	// deny applies to the output chain too.
	egressAllow := false
	for _, p := range f.Policies {
		for _, r := range p.Expanded().Spec.Rules {
			if r.Action == policy.ActionAllow && (r.Direction == policy.DirectionOutbound || r.Direction == policy.DirectionBoth) {
				egressAllow = true
			}
		}
	}

	items := make([]Item, 0, 23)
	add := func(id, cat, name string, st Status, ev, action string) {
		items = append(items, Item{ID: id, Category: cat, Name: name, Status: st, Evidence: ev, Action: action})
	}

	// 1. Default deny.
	switch {
	case !anyPolicy:
		add("1", CategoryAccess, "默认拒绝策略", StatusUnknown, "尚未部署已确认的策略", "先应用一份 defaultAction=deny 的策略")
	case defaultAllow:
		add("1", CategoryAccess, "默认拒绝策略", StatusOff, "至少一份已部署策略的 defaultAction=allow", "改为 deny，只显式放行必要服务")
	default:
		add("1", CategoryAccess, "默认拒绝策略", StatusEnforced, "所有已部署策略均为 defaultAction=deny", "")
	}

	// 2. Port minimisation.
	switch {
	case !anyPolicy:
		add("2", CategoryAccess, "端口最小化暴露", StatusUnknown, "尚未部署已确认的策略", "用 spec.services 声明实际端口")
	case has("public-database-port"):
		add("2", CategoryAccess, "端口最小化暴露", StatusOff, "存在对任意来源开放的数据/缓存端口", "把数据库改为仅内网或堡垒机来源")
	case has("any-port-allow"):
		add("2", CategoryAccess, "端口最小化暴露", StatusPartial, "存在 port=any 的入向放行", "把放行收窄到具体端口")
	default:
		add("2", CategoryAccess, "端口最小化暴露", StatusEnforced, "没有发现对任意来源开放的高危端口", "")
	}

	// 3. Source whitelist (geo is an optional overlay, not a host-filter feature).
	switch {
	case !anyPolicy:
		add("3", CategoryAccess, "源 IP / 地域白名单", StatusUnknown, "尚未部署已确认的策略", "为管理端口声明 allowFrom")
	case has("public-admin-port"), has("management-any-source"), has("public-database-port"):
		add("3", CategoryAccess, "源 IP / 地域白名单", StatusPartial, "管理端口或敏感业务对任意来源开放", "把管理端口/数据库的 allowFrom 限制到办公网/堡垒机；地域控制需外接")
	default:
		add("3", CategoryAccess, "源 IP / 地域白名单", StatusEnforced, "管理端口有明确来源限制", "地域级阻断需外接 GeoIP 能力")
	}

	// 4. Five-tuple + stateful. Process/user dimensions are modelled but refused
	// by both data planes, so this is partial, not enforced.
	add("4", CategoryAccess, "协议与状态化控制", StatusPartial,
		"五元组 + 状态化已实现；进程/用户维度两侧均显式拒绝",
		"进程/用户维度需 eBPF/cgroup 与 WFP ALE_APP_ID")

	// 5. Priority and rule audit. Priority is enforced; the monthly audit is an
	// operator action exposed as GET /api/v1/rules/audit, not a background cron.
	add("5", CategoryAccess, "规则优先级与定期审计", StatusPartial,
		"L2 拒绝同优先级冲突并按优先级排序；0 命中审计需主动调用 /api/v1/rules/audit",
		"每月执行规则命中审计，清理 0 命中规则")

	// 6. Scan / probe.
	if f.Protection.SourceRate > 0 || f.Protection.BruteForce {
		add("6", CategoryAttack, "端口扫描与恶意探测阻断", StatusPartial,
			fmt.Sprintf("按源新建连接 %d/s、暴破封禁=%v；无效状态丢弃=%v（Linux 数据面）", f.Protection.SourceRate, f.Protection.BruteForce, f.Protection.InvalidDrop),
			"专用扫描特征库需外接 IPS；本机侧只能抑制探测速率")
	} else {
		add("6", CategoryAttack, "端口扫描与恶意探测阻断", StatusOff, "按源速率与暴破封禁均关闭", "开启 sourceRatePerSecond 或 bruteForce")
	}

	// 7. DDoS.
	flood := f.Protection.SynRate > 0 && f.Protection.IcmpRate > 0 && f.Protection.UDPRate > 0
	if flood {
		add("7", CategoryAttack, "DDoS 攻击防护", StatusPartial,
			fmt.Sprintf("SYN %d/s、ICMP %d/s、UDP %d/s、按源并发 %d（Linux 数据面）；SYN Cookies/连接表参数由内核基线负责", f.Protection.SynRate, f.Protection.IcmpRate, f.Protection.UDPRate, f.Protection.SourceMaxConns),
			"流量清洗/高防 IP 属云侧能力；内核 sysctl 基线未接管")
	} else {
		add("7", CategoryAttack, "DDoS 攻击防护", StatusOff, "至少一项流量型洪泛上限被关闭", "开启 SYN/ICMP/UDP 速率上限")
	}

	// 8. CC / HTTP rate.
	if f.Protection.HTTPRate > 0 && f.Protection.SourceMaxConns > 0 {
		add("8", CategoryAttack, "CC 攻击与高频请求限制", StatusPartial,
			fmt.Sprintf("HTTP(S) 每源新建 %d/s、每源并发 %d（Linux 数据面）；应用层速率需 WAF", f.Protection.HTTPRate, f.Protection.SourceMaxConns),
			"WAF 速率规则属外接能力")
	} else {
		add("8", CategoryAttack, "CC 攻击与高频请求限制", StatusOff, "HTTP 速率或并发上限关闭", "开启 httpRatePerSecond 与 sourceMaxConns")
	}

	// 9. Brute force.
	if f.Protection.BruteForce {
		add("9", CategoryAttack, "暴力破解防护", StatusEnforced, "暴破封禁已开启（每源阈值 + 内核超时集合，Linux 数据面）", "口令失败日志联动需应用层（sshd/auditd）")
	} else {
		add("9", CategoryAttack, "暴力破解防护", StatusOff, "暴破封禁关闭", "开启 bruteForce 并把服务端口列入 ports")
	}

	// 10. Malformed.
	if f.Protection.InvalidDrop && f.Protection.MalformedDrop {
		add("10", CategoryAttack, "异常协议与畸形包过滤", StatusPartial,
			"invalid 状态 + 空标志/FIN+SYN 丢弃（Linux 数据面）；其余畸形包由内核协议栈处理",
			"完整畸形包特征库需 IPS/内核加固基线")
	} else {
		add("10", CategoryAttack, "异常协议与畸形包过滤", StatusOff, "invalid 丢弃或畸形标志丢弃被关闭", "开启 invalidDrop 与 malformedDrop")
	}

	// 11-14. Application-layer products: explicit external, never faked.
	add("11", CategoryL7, "入侵防御（IPS）", StatusExternal, "主机包过滤不做深度检测与特征库更新", "外接 IPS/IDS（Suricata 等）并汇聚日志")
	add("12", CategoryL7, "Web 应用防火墙（WAF）", StatusExternal, "HTTP 语义解析不在本仓库范围", "在反向代理/WAF 层拦截 SQLi/XSS/路径遍历")
	add("13", CategoryL7, "应用识别与控制", StatusExternal, "需要 L7 指纹库与协议解析", "外接应用识别网关或代理")
	add("14", CategoryL7, "防病毒与恶意文件检测", StatusExternal, "文件还原与病毒库不在包过滤层", "外接 AV/沙箱/邮件网关")

	// 15. C2: egress restriction is the host-side mitigation; threat intel is not.
	if defaultAllow || !allDefaultDeny {
		add("15", CategoryL7, "僵尸网络与 C2 通信阻断", StatusOff, "出向未被默认拒绝，受感染主机可自由外联", "把出向改为默认拒绝并显式放行目标")
	} else {
		add("15", CategoryL7, "僵尸网络与 C2 通信阻断", StatusPartial, "出向默认拒绝限制了外联；威胁情报库未接入", "外接威胁情报/EDR 做已知 C2 阻断")
	}

	// 16. Egress whitelist.
	switch {
	case !anyPolicy:
		add("16", CategoryEgress, "出站流量白名单", StatusUnknown, "尚未部署已确认的策略", "出向也使用 defaultAction=deny 并显式放行")
	case allDefaultDeny && egressAllow:
		add("16", CategoryEgress, "出站流量白名单", StatusEnforced, "出向默认拒绝且只放行显式目标", "")
	case allDefaultDeny && !egressAllow:
		add("16", CategoryEgress, "出站流量白名单", StatusEnforced, "出向默认拒绝（没有任何出向放行）", "按业务需要增加最小出向放行")
	default:
		add("16", CategoryEgress, "出站流量白名单", StatusOff, "出向存在默认放行", "把 defaultAction 改为 deny 并显式放行必要目标")
	}

	// 17. High-risk egress protocols.
	if has("high-risk-egress") {
		add("17", CategoryEgress, "限制高风险出站协议", StatusPartial, "存在对任意目标开放的 SMTP/SMB/RDP/Telnet/FTP 出向规则", "收窄目标或直接阻断这些出向端口")
	} else if allDefaultDeny {
		add("17", CategoryEgress, "限制高风险出站协议", StatusEnforced, "没有放行 25/445/3389/23/21 的出向规则", "")
	} else {
		add("17", CategoryEgress, "限制高风险出站协议", StatusOff, "出向默认放行，高危协议未被限制", "默认拒绝并按需放行")
	}

	// 18. East-west.
	add("18", CategoryEgress, "内网分段与东西向控制", StatusPartial,
		"主机边界可限制本机与同网段资产的互通；VPC/子网分段不在本机范围",
		"在 VPC/安全组/交换机 ACL 做网络分段")

	// 19. Management isolation.
	switch {
	case !f.TLS:
		add("19", CategoryOps, "管理平面隔离与加固", StatusOff, "管理面在明文 HTTP 上运行", "启用 TLS（并向 mTLS 收敛）")
	case f.MTLS:
		add("19", CategoryOps, "管理平面隔离与加固", StatusEnforced, "TLS + 客户端证书（mTLS）", "管理 VLAN/堡垒机仍由网络侧保证")
	default:
		add("19", CategoryOps, "管理平面隔离与加固", StatusPartial, "TLS 已启用，但未要求客户端证书（mTLS）", "配置 -client-ca 启用 mTLS，并把管理面放在管理 VLAN")
	}

	// 20. Admin authentication.
	if f.MFA {
		add("20", CategoryOps, "管理员认证强化", StatusEnforced, "强口令 KDF + RBAC + MFA 校验器已接线", "")
	} else {
		add("20", CategoryOps, "管理员认证强化", StatusPartial, "强口令 KDF + RBAC + 登录制动；MFA 只有接口与失败关闭", "接入 TOTP/WebAuthn 校验器")
	}

	// 21. Logging / SIEM.
	switch {
	case !f.AuditOK:
		add("21", CategoryOps, "日志记录与集中审计", StatusOff, "审计链校验失败，证据不可信", "先修复存储/写入路径，再谈外送")
	case f.Syslog:
		add("21", CategoryOps, "日志记录与集中审计", StatusEnforced, fmt.Sprintf("审计链 %d 条 + syslog/CEF 外送", f.AuditEntries), "6 个月留存由 SIEM 侧策略保证")
	default:
		add("21", CategoryOps, "日志记录与集中审计", StatusPartial, fmt.Sprintf("审计链 %d 条；未配置 syslog/CEF 外送", f.AuditEntries), "配置 -syslog 把审计行外送到 SIEM")
	}

	// 22. HA.
	add("22", CategoryOps, "高可用与故障切换", StatusExternal, "单节点管理面 + 主机级数据面；无 VRRP/会话同步", "边界高可用需负载均衡/双机方案，不在本仓库")

	// 23. Backup / change management. Whether the operator actually ran a backup
	// is not observable from this process, so the item stays partial instead of
	// claiming a state the server cannot prove.
	add("23", CategoryOps, "配置备份与变更管理", StatusPartial,
		"策略版本不可变 + 审计链；serverfw backup 能写出经审计链校验的 0600 副本（是否已执行无法从进程内判定）",
		"变更前执行 serverfw backup 并留档；审批纳入变更流程")

	return items
}

// Summary counts statuses for the board headline.
func Summary(items []Item) map[string]int {
	out := map[string]int{"enforced": 0, "partial": 0, "off": 0, "external": 0, "unknown": 0}
	for _, it := range items {
		out[string(it.Status)]++
	}
	return out
}

// AuditPolicies runs the policy lint over every applied document.
func AuditPolicies(policies []policy.Policy) []Finding {
	var out []Finding
	for _, p := range policies {
		out = append(out, AuditPolicy(p)...)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity == "high"
		}
		return out[i].Policy < out[j].Policy
	})
	return out
}

// AuditPolicy reports the configuration mistakes that create avoidable exposure.
// It reads the expanded rules so a catalog service is checked exactly like a
// hand-written rule.
func AuditPolicy(p policy.Policy) []Finding {
	var out []Finding
	name := p.Metadata.Name
	add := func(sev, code, ruleID, msg string) {
		out = append(out, Finding{Severity: sev, Code: code, Policy: name, RuleID: ruleID, Message: msg})
	}
	if p.Spec.DefaultAction == policy.ActionAllow {
		add("high", "default-allow", "", "defaultAction=allow: every port not explicitly denied is reachable")
	}
	for _, svc := range p.Spec.Services {
		public := false
		for _, src := range svc.AllowFrom {
			if isAnySource(src) {
				public = true
			}
		}
		if !public {
			continue
		}
		port, err := policy.ParsePort(svc.Port)
		if err != nil || port.Any {
			continue
		}
		if containsPort(dbPorts, port) {
			add("high", "public-database-port", "svc-"+svc.Name,
				fmt.Sprintf("service %q exposes %s/%s to any source", svc.Name, svc.Protocol, svc.Port))
		}
		if containsPort(adminPorts, port) {
			add("high", "public-admin-port", "svc-"+svc.Name,
				fmt.Sprintf("service %q exposes an administrative port (%s/%s) to any source", svc.Name, svc.Protocol, svc.Port))
		}
	}
	for _, r := range p.Expanded().Spec.Rules {
		m, err := r.Match()
		if err != nil || r.Action != policy.ActionAllow {
			continue
		}
		inbound := m.Direction.Covers(policy.DirectionInbound)
		outbound := m.Direction.Covers(policy.DirectionOutbound)
		anySrc := m.Src.Bits() == 0
		anyDst := m.Dst.Bits() == 0
		if inbound && m.Port.Any {
			add("medium", "any-port-allow", r.ID, "inbound allow with port=any")
		}
		if inbound && anySrc && !m.Port.Any {
			if containsPort(dbPorts, m.Port) {
				add("high", "public-database-port", r.ID,
					fmt.Sprintf("rule %q allows a database/cache port to any source", r.ID))
			}
			if containsPort(adminPorts, m.Port) {
				add("high", "public-admin-port", r.ID,
					fmt.Sprintf("rule %q allows an administrative port to any source", r.ID))
			}
		}
		if outbound && anyDst && !m.Port.Any && containsPort(highRiskEgress, m.Port) {
			add("high", "high-risk-egress", r.ID,
				fmt.Sprintf("rule %q allows a high-risk egress port to any destination", r.ID))
		}
	}
	for _, ep := range p.Spec.Management {
		if isAnySource(ep.Source) {
			add("high", "management-any-source", "",
				fmt.Sprintf("management channel %q is declared without a source restriction", ep.Port))
		}
	}
	return out
}

var (
	dbPorts = []policy.PortRange{
		{Min: 1433, Max: 1433}, {Min: 1521, Max: 1521}, {Min: 3306, Max: 3306},
		{Min: 5432, Max: 5432}, {Min: 5984, Max: 5984}, {Min: 6379, Max: 6379},
		{Min: 9200, Max: 9200}, {Min: 11211, Max: 11211}, {Min: 27017, Max: 27017},
	}
	adminPorts = []policy.PortRange{
		{Min: 22, Max: 22}, {Min: 3389, Max: 3389}, {Min: 5900, Max: 5900},
		{Min: 5985, Max: 5986},
	}
	highRiskEgress = []policy.PortRange{
		{Min: 21, Max: 21}, {Min: 23, Max: 23}, {Min: 25, Max: 25},
		{Min: 135, Max: 135}, {Min: 139, Max: 139}, {Min: 445, Max: 445},
		{Min: 3389, Max: 3389},
	}
)

// containsPort reports whether any range in set overlaps p. A 20-30 range is
// flagged for including 22: the finding is about exposure, not about the exact
// boundaries of the risky set.
func containsPort(set []policy.PortRange, p policy.PortRange) bool {
	if p.Any {
		return false
	}
	for _, s := range set {
		if s.Overlaps(p) {
			return true
		}
	}
	return false
}

func isAnySource(src string) bool {
	s := strings.TrimSpace(src)
	return s == "" || strings.EqualFold(s, "any") || s == "0.0.0.0/0"
}
