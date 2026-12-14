# WAF PoC 工具包

对应方案 v2.0 第五章 28 条用例（Gate 11 条）。

## 用法

    python run.py --dry-run                       # 校验 28 条用例配置
    python run.py --base https://waf-lab.example --report result.json

## 判定口径

| 动作 | 识别规则 |
|---|---|
| blocked | 400/403/406/418/501 |
| ratelimited | 429 |
| challenged | 200 且响应含挑战页特征词 |
| allowed | 2xx/3xx |

- PASS = 实际动作落在该用例 accept 集合内
- PARTIAL = 部分请求命中（多见于限流/多点位注入）
- FAIL = 未命中
- 计分：PASS 2 分 / PARTIAL 1 分 / FAIL 0 分，满分 56；Gate 用例非 PASS 即整体 FAIL

## 注意

- 仅对授权环境执行；先跑 --dry-run。
- TC-13/TC-15 会并发发压（120/60 请求），确认压测窗口后再跑。
- 结果 JSON 可直接粘进「评分表.xlsx → 04-PoC记录」。
