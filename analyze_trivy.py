import json
import os
from collections import Counter
from html import escape

# ==========================
# 1. 读取扫描报告
# ==========================

os.makedirs("reports", exist_ok=True)

with open("reports/trivy-report.json", "r", encoding="utf-8") as f:
    trivy_report = json.load(f)

with open("semgrep-report.json", "r", encoding="utf-8") as f:
    semgrep_report = json.load(f)

with open("whitelist.json", "r", encoding="utf-8") as f:
    whitelist = json.load(f)

trivy_counts = Counter()
trivy_issues = []
trivy_whitelist = set(whitelist.get("trivy", []))
semgrep_whitelist = set(whitelist.get("semgrep", []))

# ==========================
# 2. 分析 Trivy 镜像漏洞
# ==========================

for result in trivy_report.get("Results", []):
    for vuln in result.get("Vulnerabilities") or []:
        severity = vuln.get("Severity", "UNKNOWN")
        trivy_counts[severity] += 1

        trivy_issues.append({
            "id": vuln.get("VulnerabilityID", ""),
            "package": vuln.get("PkgName", ""),
            "version": vuln.get("InstalledVersion", ""),
            "fixed_version": vuln.get("FixedVersion", ""),
            "severity": severity,
            "title": vuln.get("Title", ""),
            "description": vuln.get("Description", ""),
            "whitelisted": vuln.get("VulnerabilityID", "") in trivy_whitelist
        })

print("\n========== Trivy 镜像漏洞统计 ==========")
for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]:
    print(f"{level}: {trivy_counts[level]}")

print("\n========== Trivy 漏洞详情 ==========")
for issue in trivy_issues:
    if issue["severity"] in ["CRITICAL", "HIGH"]:
        status = "白名单放行" if issue["whitelisted"] else "需要处理"
        print(f"""
漏洞编号：{issue['id']}
漏洞等级：{issue['severity']}
软件包：{issue['package']}
当前版本：{issue['version']}
修复版本：{issue['fixed_version'] or '暂无修复版本'}
处理状态：{status}
----------------------------------------
""")

# ==========================
# 3. 分析 Semgrep 代码问题
# ==========================

semgrep_counts = Counter()
semgrep_issues = []

for result in semgrep_report.get("results", []):
    extra = result.get("extra", {})
    severity = extra.get("severity", "INFO")

    semgrep_counts[severity] += 1

    semgrep_issues.append({
        "rule": result.get("check_id", ""),
        "file": result.get("path", ""),
        "line": result.get("start", {}).get("line", ""),
        "severity": severity,
        "message": extra.get("message", ""),
        "fix": extra.get("fix") or "暂无自动修复建议",
        "whitelisted": result.get("check_id", "") in semgrep_whitelist
    })

print("\n========== Semgrep 代码问题统计 ==========")
for level in ["ERROR", "WARNING", "INFO"]:
    print(f"{level}: {semgrep_counts[level]}")

print("\n========== Semgrep 问题详情 ==========")
for issue in semgrep_issues:
    print(f"""
规则编号：{issue['rule']}
文件位置：{issue['file']}
代码行数：{issue['line']}
问题等级：{issue['severity']}
问题描述：{issue['message']}
修复建议：{issue['fix']}
----------------------------------------
""")

# ==========================
# 4. 综合安全判断
# ==========================

blocked = (
    any(
        issue["severity"] in ["CRITICAL", "HIGH"]
        and not issue["whitelisted"]
        for issue in trivy_issues
    )
    or any(
        issue["severity"] == "ERROR"
        and not issue["whitelisted"]
        for issue in semgrep_issues
    )
    or bool(semgrep_report.get("errors"))
)

# ==========================
# 5. 生成统一 JSON 安全报告
# ==========================

security_report = {
    "trivy": {
        "summary": dict(trivy_counts),
        "issues": trivy_issues
    },
    "semgrep": {
        "summary": dict(semgrep_counts),
        "issues": semgrep_issues,
        "errors": semgrep_report.get("errors", [])
    },
    "deployment": {
        "allowed": not blocked,
        "status": "通过" if not blocked else "不通过"
    }
}

with open("security-result.json", "w", encoding="utf-8") as f:
    json.dump(security_report, f, ensure_ascii=False, indent=4)

print("\n安全 JSON 报告已生成：security-result.json")

# ==========================
# 6. 生成 HTML 综合安全报告
# ==========================

def e(value):
    """对报告中的文本进行 HTML 转义，避免特殊字符破坏页面。"""
    return escape(str(value if value is not None else ""))


def make_rows(items, columns, empty_text):
    if not items:
        return f'<tr><td colspan="{len(columns)}" class="empty">{e(empty_text)}</td></tr>'

    rows = []
    for item in items:
        cells = []
        for key, formatter in columns:
            value = formatter(item) if formatter else item.get(key, "")
            cells.append(f"<td>{e(value)}</td>")
        rows.append("<tr>" + "".join(cells) + "</tr>")
    return "\n".join(rows)


trivy_columns = [
    ("id", None),
    ("severity", None),
    ("package", None),
    ("version", None),
    ("fixed_version", None),
    ("whitelisted", lambda x: "白名单放行" if x["whitelisted"] else "需要处理")
]

semgrep_columns = [
    ("rule", None),
    ("severity", None),
    ("file", None),
    ("line", None),
    ("message", None),
    ("fix", None),
    ("whitelisted", lambda x: "白名单放行" if x["whitelisted"] else "未放行")
]

# CRITICAL、HIGH 和 UNKNOWN 默认显示；MEDIUM、LOW 放入折叠区域
trivy_main_issues = [
    issue for issue in trivy_issues
    if issue["severity"] not in ["MEDIUM", "LOW"]
]
trivy_medium_low_issues = [
    issue for issue in trivy_issues
    if issue["severity"] in ["MEDIUM", "LOW"]
]

trivy_main_rows = make_rows(
    trivy_main_issues,
    trivy_columns,
    "未发现严重、高危或其他等级漏洞"
)
trivy_medium_low_rows = make_rows(
    trivy_medium_low_issues,
    trivy_columns,
    "未发现 MEDIUM 和 LOW 等级漏洞"
)

semgrep_rows = make_rows(
    semgrep_issues,
    semgrep_columns,
    "未发现源代码问题"
)

trivy_summary_rows = "".join(
    f"<tr><td>{e(level)}</td><td>{trivy_counts[level]}</td></tr>"
    for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
)

semgrep_summary_rows = "".join(
    f"<tr><td>{e(level)}</td><td>{semgrep_counts[level]}</td></tr>"
    for level in ["ERROR", "WARNING", "INFO"]
)

semgrep_errors = semgrep_report.get("errors", [])
error_html = (
    "".join(f"<li>{e(error.get('message', error))}</li>" for error in semgrep_errors)
    if semgrep_errors else "<li>无扫描错误</li>"
)

status_text = "安全检测通过，可以部署" if not blocked else "安全检测不通过，禁止部署"
status_class = "passed" if not blocked else "failed"

html_content = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>综合安全检测报告</title>
<style>
    * {{ box-sizing: border-box; }}
    body {{
        margin: 0;
        padding: 28px 2%;
        font-family: "Microsoft YaHei", Arial, sans-serif;
        background: #f5f7fa;
        color: #344054;
    }}
    .container {{ width: 96%; max-width: 1800px; margin: auto; }}
    h1 {{ margin-bottom: 8px; color: #263445; }}
    h2 {{
        margin-top: 30px;
        border-left: 4px solid #9aafc5;
        padding-left: 10px;
        color: #34495e;
    }}
    .subtitle {{ color: #7b8794; margin-bottom: 24px; }}
    .status {{
        padding: 18px 22px;
        border-radius: 8px;
        font-weight: bold;
        margin: 20px 0;
        background: #eaf3ed;
        color: #477457;
        border: 1px solid #d5e7da;
    }}
    .status.failed {{
        background: #f8eded;
        color: #985858;
        border-color: #ecdada;
    }}
    .cards {{
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
        gap: 14px;
    }}
    .card {{
        background: #ffffff;
        padding: 18px;
        border: 1px solid #e8edf2;
        border-radius: 8px;
    }}
    .card .number {{
        font-size: 28px;
        font-weight: bold;
        margin-top: 8px;
        color: #526b83;
    }}
    .table-wrap {{
        width: 100%;
        overflow-x: auto;
        margin-top: 12px;
        background: #ffffff;
        border: 1px solid #e5eaf0;
        border-radius: 8px;
    }}
    table {{
        width: 100%;
        min-width: 1000px;
        border-collapse: collapse;
        table-layout: auto;
        font-size: 13px;
        overflow-wrap: anywhere;
    }}
    th, td {{
        padding: 12px 10px;
        border: 1px solid #e7ebf0;
        text-align: center;
        vertical-align: middle;
        line-height: 1.6;
    }}
    th {{
        background: #eaf0f5;
        color: #46586a;
        font-weight: 600;
        white-space: nowrap;
    }}
    tr:nth-child(even) {{ background: #f8fafc; }}
    tr:hover {{ background: #f0f4f8; }}
    .empty {{ text-align: center; color: #7b8794; padding: 22px; }}
    .fold-section {{
        margin-top: 14px;
        border: 1px solid #e1e7ee;
        border-radius: 8px;
        background: #ffffff;
        overflow: hidden;
    }}
    .fold-section summary {{
        padding: 14px 18px;
        cursor: pointer;
        color: #52677d;
        background: #edf2f6;
        font-weight: 600;
        text-align: center;
        user-select: none;
    }}
    .fold-section summary:hover {{ background: #e5ecf2; }}
    .fold-content {{ padding: 0 12px 12px; }}
    ul {{
        background: #ffffff;
        padding: 18px 18px 18px 38px;
        border: 1px solid #e8edf2;
        border-radius: 8px;
    }}
    .footer {{ color: #8a95a3; margin-top: 28px; font-size: 12px; text-align: center; }}
    @media (max-width: 700px) {{
        body {{ padding: 16px 8px; }}
        .container {{ width: 100%; }}
        h1 {{ font-size: 22px; }}
    }}
</style>
</head>
<body>
<div class="container">
    <h1>综合安全检测报告</h1>
    <div class="subtitle">由 Jenkins 流水线自动生成，包含 Semgrep 源代码扫描与 Trivy 镜像漏洞扫描结果。</div>

    <div class="status {status_class}">{e(status_text)}</div>

    <div class="cards">
        <div class="card">Trivy 漏洞总数<div class="number">{len(trivy_issues)}</div></div>
        <div class="card">Semgrep 问题总数<div class="number">{len(semgrep_issues)}</div></div>
        <div class="card">Trivy 高危及严重漏洞<div class="number">{trivy_counts['CRITICAL'] + trivy_counts['HIGH']}</div></div>
        <div class="card">Semgrep ERROR<div class="number">{semgrep_counts['ERROR']}</div></div>
    </div>

    <h2>一、Trivy 镜像漏洞统计</h2>
    <div class="table-wrap">
        <table>
            <thead><tr><th>漏洞等级</th><th>数量</th></tr></thead>
            <tbody>{trivy_summary_rows}</tbody>
        </table>
    </div>

    <h2>二、Trivy 漏洞详情</h2>
    <div class="table-wrap">
        <table>
            <thead><tr>
                <th>漏洞编号</th><th>等级</th><th>软件包</th>
                <th>当前版本</th><th>修复版本</th><th>处理状态</th>
            </tr></thead>
            <tbody>{trivy_main_rows}</tbody>
        </table>
    </div>

    <details class="fold-section">
        <summary>展开 MEDIUM 和 LOW 漏洞详情（共 {len(trivy_medium_low_issues)} 项）</summary>
        <div class="fold-content">
            <div class="table-wrap">
                <table>
                    <thead><tr>
                        <th>漏洞编号</th><th>等级</th><th>软件包</th>
                        <th>当前版本</th><th>修复版本</th><th>处理状态</th>
                    </tr></thead>
                    <tbody>{trivy_medium_low_rows}</tbody>
                </table>
            </div>
        </div>
    </details>

    <h2>三、Semgrep 源代码问题统计</h2>
    <div class="table-wrap">
        <table>
            <thead><tr><th>问题等级</th><th>数量</th></tr></thead>
            <tbody>{semgrep_summary_rows}</tbody>
        </table>
    </div>

    <h2>四、Semgrep 问题详情</h2>
    <div class="table-wrap">
        <table>
            <thead><tr>
                <th>规则编号</th><th>等级</th><th>文件</th><th>行号</th>
                <th>问题描述</th><th>修复建议</th><th>处理状态</th>
            </tr></thead>
            <tbody>{semgrep_rows}</tbody>
        </table>
    </div>

    <h2>五、Semgrep 扫描错误</h2>
    <ul>{error_html}</ul>

    <div class="footer">报告由 analyze_trivy.py 自动生成。</div>
</div>
</body>
</html>
"""

html_path = os.path.join("reports", "security-report.html")
with open(html_path, "w", encoding="utf-8") as f:
    f.write(html_content)

print(f"\nHTML 综合安全报告已生成：{html_path}")

# ==========================
# 7. 输出综合安全检测结果
# ==========================

print("\n========== 综合安全检测结果 ==========")

if blocked:
    print("检测不通过，禁止部署！")
    raise SystemExit(1)
else:
    print("检测通过，允许部署！")
    raise SystemExit(0)
