# WAF 项目执行包（对应方案 v2.0）

| 路径 | 用途 |
|---|---|
| eval/WAF选型与PoC执行表.xlsx | 6 个表：参数台账 / 准入 Gate / 选型评分（自动加权）/ PoC 记录（自动计分）/ 预算 / 里程碑 |
| poc/cases.json | 28 条用例定义（11 条 Gate），与第五章一一对应 |
| poc/run.py | 用例执行器，输出 result.json，可直接回填执行表 |
| poc/README.md | 运行方式与判定口径 |
| eval/gen_scoresheet.py | 执行表生成脚本（改权重或加用例后重跑即可） |

## 跑起来

    python poc/run.py --dry-run
    python poc/run.py --base https://waf-lab.example --report result.json

不影响同目录的 Go 模块（本目录无 .go 文件）。
