
import json
from collections import Counter

# ==========================
# 1. 读取扫描报告
# ==========================

with open("reports/trivy-report.json", "r", encoding="utf-8") as f:
    trivy_report = json.load(f)

with open("semgrep-report.json", "r", encoding="utf-8") as f:
    semgrep_report = json.load(f)

with open("whitelist.json", "r", encoding="utf-8") as f:
    whitelist = json.load(f)


# ==========================
# 2. 分析 Trivy 镜像漏洞
# ==========================

trivy_counts = Counter()
trivy_issues = []
trivy_whitelist = set(whitelist.get("trivy", []))
semgrep_whitelist = set(whitelist.get("semgrep", []))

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
# 5. 生成统一安全报告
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

print("\n安全报告已生成：security-result.json")

print("\n========== 综合安全检测结果 ==========")

if blocked:
    print("检测不通过，禁止部署！")
    exit(1)
else:
    print("检测通过，允许部署！")
    exit(0)
