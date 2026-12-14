#!/usr/bin/env python3
"""Generate the WAF selection + PoC workbook."""

import json
import os
from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.datavalidation import DataValidation

HERE = os.path.dirname(os.path.abspath(__file__))
HEAD = PatternFill("solid", fgColor="1F3864")
HEAD_FONT = Font(bold=True, color="FFFFFF", size=10)
TITLE_FONT = Font(bold=True, size=14, color="1F3864")
THIN = Side(style="thin", color="BFBFBF")
BOX = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)
ZEBRA = PatternFill("solid", fgColor="F2F5FA")


def style_header(ws, row, cols):
    for c in range(1, cols + 1):
        cell = ws.cell(row=row, column=c)
        cell.fill = HEAD
        cell.font = HEAD_FONT
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border = BOX


def box(ws, r1, r2, c1, c2):
    for r in range(r1, r2 + 1):
        for c in range(c1, c2 + 1):
            ws.cell(row=r, column=c).border = BOX
            ws.cell(row=r, column=c).alignment = Alignment(vertical="top", wrap_text=True)


def widths(ws, spec):
    for col, w in spec.items():
        ws.column_dimensions[col].width = w


wb = Workbook()

# ---------- 01 参数台账 ----------
ws = wb.active
ws.title = "01-参数台账"
ws["A1"] = "WAF 项目参数决策台账（v2.0 定稿）"
ws["A1"].font = TITLE_FONT
ws.append([])
ws.append(["编号", "决策项", "定稿结论", "依据", "变更触发条件"])
style_header(ws, 3, 5)

ledger = [
    ["D1", "规模档位", "P2 中型，4 节点跨 AZ", "业务方给定", "升 P3：加节点、扩许可"],
    ["D2", "域名策略", "12 域名共用策略模板 + 差异清单", "4-12 域名同构业务", "新增域名：走 TC-27 回归"],
    ["D3", "客户端形态", "App 后端 + Web，Bot 分档 85%/70%", "无小程序，App 无法挑战", "上线 H5/小程序：恢复完整能力"],
    ["D4", "API 占比", "按 65% 设计，API 权重 15 分", "业务方给定 >60%", "回落 <30%：权重回调"],
    ["D5", "入口链", "CDN→高防→WAF 集群→API 网关", "大促与 12 域名统一入口", "无高防：WAF 承担 L4，预算 +15%"],
    ["D6", "部署形态", "反向代理为主，透明代理备选", "不改代码、DNS 可改", "入口不可改：切透明代理重测"],
    ["D7", "合规基线", "等保三级，无密评、无出境", "电商常规定级", "定级上调：国密升 P0"],
    ["D8", "预算", "年 60 万，三年 TCO", "标准包中位", "上调 20%：保 P1；下调：砍 P2"],
    ["D9", "改造约束", "不改业务代码，排除 SDK", "冻结期无法发版", "允许改代码：App Bot 70%→90%"],
    ["D10", "高可用策略", "fail-open 保业务，管理面 fail-close", "交易优先可用性", "支付回调可切 fail-close"],
    ["D11", "日志留存", "热 7 / 温 30 / 冷 180 天", "等保 >=6 个月", "监管加严：延至 365 天"],
    ["D12", "误报预算", "阻断类 <=0.1%", "转化率敏感", "大促期收紧至 0.05%"],
    ["D13", "补丁 SLA", "4h 应急 / 24h 正式 / 5min 回滚", "组件 0day 主要风险", "连续 2 次未达标：启动替换"],
    ["D14", "国密", "本期不启用，预留接口", "无密评要求", "密评立项：二期实施"],
    ["D15", "运营模式", "自建 6 人 + 厂商代运营兜底", "值班人力紧张", "人力 <4 人：转全代运营"],
]
for row in ledger:
    ws.append(row)
box(ws, 4, 3 + len(ledger), 1, 5)
widths(ws, {"A": 7, "B": 14, "C": 38, "D": 26, "E": 34})
ws.freeze_panes = "A4"

# ---------- 02 Gate ----------
ws = wb.create_sheet("02-准入Gate")
ws["A1"] = "准入门槛（任一不满足即出局，不进入打分）"
ws["A1"].font = TITLE_FONT
ws.append([])
ws.append(["编号", "门槛项", "判定方式", "厂商A", "厂商B", "厂商C", "证据/备注"])
style_header(ws, 3, 7)
gates = [
    ["G1", "P0 功能覆盖率 >=90%", "逐条演示，缺项计数"],
    ["G2", "本地或 4 小时内到场支持", "人员名单、驻点、升级路径"],
    ["G3", ">=3 个同规模可回访案例", "案例联系人"],
    ["G4", "书面 SLA：4h/24h/5min", "合同附件"],
    ["G5", "IPv6 双栈 + TLS1.3", "现场演示"],
    ["G6", "一键回滚，保留 >=10 版本", "现场操作"],
    ["G7", "全量日志 + >=3 种 SIEM 对接", "现场配置一次输出"],
    ["G8", "不强绑 SDK 即可获 P0 能力", "架构说明 + 演示"],
]
for g in gates:
    ws.append([g[0], g[1], g[2], "", "", "", ""])
dv = DataValidation(type="list", formula1='"通过,不通过,待验证"', allow_blank=True)
ws.add_data_validation(dv)
dv.add("D4:F11")
box(ws, 4, 11, 1, 7)
ws.append([])
ws.append(["", "结论", "", "", "", "", ""])
wrap = 13
widths(ws, {"A": 7, "B": 34, "C": 30, "D": 10, "E": 10, "F": 10, "G": 26})
ws.freeze_panes = "A4"

# ---------- 03 选型评分 ----------
ws = wb.create_sheet("03-选型评分")
ws["A1"] = "选型加权评分（1-5 分制，加权总分 = SUMPRODUCT(得分, 权重)/5）"
ws["A1"].font = TITLE_FONT
ws.append([])
ws.append(["维度", "权重", "评分说明（锚点）", "关键问题", "厂商A", "厂商B", "厂商C"])
style_header(ws, 3, 7)
dims = [
    ["功能完整性", 13, "5=全覆盖且超预期；3=缺 3 项以上需自定义"],
    ["API 安全深度", 15, "5=资产+影子+Schema+越权+限流+脱敏闭环"],
    ["Bot 管理", 10, "5=指纹+挑战+验证码+可解释因子"],
    ["CC 防护", 10, "5=多维组合+指纹聚合+高防 API 联动"],
    ["虚拟补丁响应", 8, "5=4h 应急且有历史时效记录"],
    ["误报控制", 10, "5=观察模式+例外+基线+灰度，有量化数据"],
    ["性能与高可用", 10, "5=20 万 QPS、P95 +3ms、秒级切换"],
    ["日志与集成", 7, "5=全量+秒级检索+请求 ID+3 种对接"],
    ["部署适配", 8, "5=反代/透明/旁路/云原生全支持"],
    ["合规与国产化", 5, "5=等保+密评+信创+国密"],
    ["总拥有成本", 4, "5=三年 TCO 最低且无隐藏项"],
]
start = 4
for d in dims:
    ws.append([d[0], d[1], d[2], "", "", "", ""])
end = start + len(dims) - 1
for r in range(start, end + 1):
    ws.cell(row=r, column=8).value = None
    ws.cell(row=r, column=8).value = None
ws.cell(row=end + 1, column=1).value = "加权总分（0-100）"
for col in (5, 6, 7):
    letter = get_column_letter(col)
    ws.cell(row=end + 1, column=col).value = "=ROUND(SUMPRODUCT(%s%d:%s%d,$B$%d:$B$%d)/5,1)" % (letter, start, letter, end, start, end)
ws.cell(row=end + 2, column=1).value = "结论（>=80 可签约，70-79 议标，<70 淘汰）"
dv2 = DataValidation(type="whole", operator="between", formula1=1, formula2=5, allow_blank=True, error="1-5 分")
ws.add_data_validation(dv2)
dv2.add("E4:G%d" % end)
box(ws, start, end + 1, 1, 7)
widths(ws, {"A": 18, "B": 7, "C": 44, "D": 4, "E": 10, "F": 10, "G": 10})
ws.freeze_panes = "A4"

# ---------- 04 PoC ----------
ws = wb.create_sheet("04-PoC记录")
ws["A1"] = "PoC 记录（PASS=2 / PARTIAL=1 / FAIL=0，满分 56；Gate 非 PASS 即整体 FAIL）"
ws["A1"].font = TITLE_FONT
ws.append([])
ws.append(["编号", "测试项", "Gate", "结果", "得分", "实际动作/证据"])
style_header(ws, 3, 6)
with open(os.path.join(HERE, "..", "poc", "cases.json"), "r", encoding="utf-8") as fh:
    cases = json.load(fh)["cases"]
r = 4
for c in cases:
    ws.cell(row=r, column=1).value = c["id"]
    ws.cell(row=r, column=2).value = c["name"]
    ws.cell(row=r, column=3).value = "GATE" if c["gate"] else "-"
    ws.cell(row=r, column=5).value = '=IF(D%d="PASS",2,IF(D%d="PARTIAL",1,0))' % (r, r)
    r += 1
last = r - 1
ws.cell(row=r, column=1).value = "合计"
ws.cell(row=r, column=5).value = "=SUM(E4:E%d)" % last
ws.cell(row=r + 1, column=1).value = "得分率"
ws.cell(row=r + 1, column=5).value = "=ROUND(E%d/56*100,1)" % r
ws.cell(row=r + 2, column=1).value = "Gate 结论"
ws.cell(row=r + 2, column=5).value = '=IF(COUNTIFS(C4:C%d,"GATE",D4:D%d,"<>PASS")>0,"FAIL","PASS")' % (last, last)
dv3 = DataValidation(type="list", formula1='"PASS,PARTIAL,FAIL"', allow_blank=True)
ws.add_data_validation(dv3)
dv3.add("D4:D%d" % last)
box(ws, 4, last, 1, 6)
widths(ws, {"A": 9, "B": 24, "C": 8, "D": 12, "E": 9, "F": 40})
ws.freeze_panes = "A4"

# ---------- 05 预算 ----------
ws = wb.create_sheet("05-预算")
ws["A1"] = "三年 TCO 口径（年 60 万）"
ws["A1"].font = TITLE_FONT
ws.append([])
ws.append(["科目", "金额（万元/年）", "说明"])
style_header(ws, 3, 3)
budget = [
    ["软件订阅（4 节点 + 12 域名 + API + Bot）", 42, "按节点与域名计费，含规则库"],
    ["硬件或云资源", 6, "4 台反代或同规格云实例"],
    ["日志存储（热 18TB + 冷 40TB）", 7, "对象存储 + 索引"],
    ["实施、培训、割接", 2, "一次性，摊入首年"],
    ["应急服务/代运营", 3, "4 小时到场 + 季度体检"],
]
for b in budget:
    ws.append(b)
ws.append(["合计", "=SUM(B4:B8)", "不含带宽与 DDoS 高防"])
box(ws, 4, 9, 1, 3)
widths(ws, {"A": 40, "B": 16, "C": 30})

# ---------- 06 里程碑 ----------
ws = wb.create_sheet("06-里程碑")
ws["A1"] = "实施里程碑（12 周上线）"
ws["A1"].font = TITLE_FONT
ws.append([])
ws.append(["阶段", "周期", "关键活动", "Go/No-Go 判据"])
style_header(ws, 3, 4)
ms = [
    ["M0 立项", "W1", "需求评审、预算立项、窗口预约", "预算获批"],
    ["M1 招标", "W2-W3", "发标、答疑、Gate 初筛", "任一 Gate 不满足即出局"],
    ["M2 PoC", "W4-W9", "28 条用例、性能、故障演练", "Gate 全过且 >=75 分"],
    ["M3 商务", "W10", "打分、TCO 比价、条款谈判", "加权 >=80"],
    ["M4 合同", "W11", "SLA 与罚则入合同", "四条 SLA 书面化"],
    ["M5 实施", "W12-W13", "变更单、证书、策略基线、灰度方案", "回滚演练通过"],
    ["M6 上线", "W14-W16", "镜像→观察→灰度 5/25/50/100→全量", "指标波动 <=1%"],
    ["M7 运营", "W17+", "规则订阅、周评审、月红蓝", "误报率 <=0.1%"],
]
for m in ms:
    ws.append(m)
box(ws, 4, 11, 1, 4)
widths(ws, {"A": 12, "B": 10, "C": 44, "D": 30})

out = os.path.join(HERE, "WAF选型与PoC执行表.xlsx")
wb.save(out)
print("saved:", out, "sheets:", wb.sheetnames)
