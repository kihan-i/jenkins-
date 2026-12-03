package com.example.demo;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;

public class SecurityReportAnalyzer {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final List<String> TRIVY_LEVELS =
            List.of("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN");
    private static final List<String> SEMGREP_LEVELS =
            List.of("ERROR", "WARNING", "INFO");

    public static void main(String[] args) {
        try {
            run();
        } catch (Exception e) {
            System.err.println("安全分析程序执行失败：" + e.getMessage());
            e.printStackTrace();
            System.exit(2);
        }
    }

    private static void run() throws Exception {
        Path reports = Path.of("reports");
        Files.createDirectories(reports);

        JsonNode trivy = MAPPER.readTree(reports.resolve("trivy-report.json").toFile());
        JsonNode semgrep = MAPPER.readTree(Path.of("semgrep-report.json").toFile());
        JsonNode whitelist = MAPPER.readTree(Path.of("whitelist.json").toFile());

        Set<String> trivyAllowed = stringSet(whitelist.path("trivy"));
        Set<String> semgrepAllowed = stringSet(whitelist.path("semgrep"));
        Map<String, Integer> trivyCounts = counts(TRIVY_LEVELS);
        Map<String, Integer> semgrepCounts = counts(SEMGREP_LEVELS);
        List<Map<String, Object>> trivyIssues = new ArrayList<>();
        List<Map<String, Object>> semgrepIssues = new ArrayList<>();

        // 分析 Trivy 漏洞
        for (JsonNode result : array(trivy.path("Results"))) {
            for (JsonNode vuln : array(result.path("Vulnerabilities"))) {
                String id = value(vuln, "VulnerabilityID", "");
                String severity = value(vuln, "Severity", "UNKNOWN");
                addCount(trivyCounts, severity);
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("id", id);
                item.put("package", value(vuln, "PkgName", ""));
                item.put("version", value(vuln, "InstalledVersion", ""));
                item.put("fixed_version", value(vuln, "FixedVersion", ""));
                item.put("severity", severity);
                item.put("title", value(vuln, "Title", ""));
                item.put("description", value(vuln, "Description", ""));
                item.put("whitelisted", trivyAllowed.contains(id));
                trivyIssues.add(item);
            }
        }

        // 分析 Semgrep 结果
        for (JsonNode result : array(semgrep.path("results"))) {
            JsonNode extra = result.path("extra");
            String rule = value(result, "check_id", "");
            String severity = value(extra, "severity", "INFO");
            addCount(semgrepCounts, severity);
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("rule", rule);
            item.put("file", value(result, "path", ""));
            item.put("line", result.path("start").path("line").asText(""));
            item.put("severity", severity);
            item.put("message", value(extra, "message", ""));
            String fix = value(extra, "fix", "");
            item.put("fix", fix.isBlank() ? "暂无自动修复建议" : fix);
            item.put("whitelisted", semgrepAllowed.contains(rule));
            semgrepIssues.add(item);
        }

        printCounts("Trivy 镜像漏洞统计", trivyCounts, TRIVY_LEVELS);
        printCounts("Semgrep 代码问题统计", semgrepCounts, SEMGREP_LEVELS);

        // 安全门禁规则与原 Python 程序保持一致
        boolean blocked = trivyIssues.stream().anyMatch(i ->
                ("CRITICAL".equals(i.get("severity")) || "HIGH".equals(i.get("severity")))
                        && !Boolean.TRUE.equals(i.get("whitelisted")))
                || semgrepIssues.stream().anyMatch(i ->
                "ERROR".equals(i.get("severity"))
                        && !Boolean.TRUE.equals(i.get("whitelisted")))
                || !array(semgrep.path("errors")).isEmpty();

        // 生成 security-result.json
        ObjectNode output = MAPPER.createObjectNode();
        ObjectNode trivyNode = output.putObject("trivy");
        trivyNode.set("summary", MAPPER.valueToTree(trivyCounts));
        trivyNode.set("issues", MAPPER.valueToTree(trivyIssues));
        ObjectNode semgrepNode = output.putObject("semgrep");
        semgrepNode.set("summary", MAPPER.valueToTree(semgrepCounts));
        semgrepNode.set("issues", MAPPER.valueToTree(semgrepIssues));
        semgrepNode.set("errors", semgrep.has("errors")
                ? semgrep.path("errors") : MAPPER.createArrayNode());
        ObjectNode deployment = output.putObject("deployment");
        deployment.put("allowed", !blocked);
        deployment.put("status", blocked ? "不通过" : "通过");
        MAPPER.writerWithDefaultPrettyPrinter()
                .writeValue(Path.of("security-result.json").toFile(), output);

        // 生成 HTML 报告
        String html = buildHtml(trivyCounts, semgrepCounts, trivyIssues,
                semgrepIssues, semgrep.path("errors"), blocked);
        Files.writeString(reports.resolve("security-report.html"), html, StandardCharsets.UTF_8);

        System.out.println("已生成 security-result.json");
        System.out.println("已生成 reports/security-report.html");
        if (blocked) {
            System.out.println("检测不通过，禁止部署！");
            System.exit(1);
        } else {
            System.out.println("检测通过，允许部署！");
            System.exit(0);
        }
    }

    private static List<JsonNode> array(JsonNode node) {
        List<JsonNode> list = new ArrayList<>();
        if (node != null && node.isArray()) node.forEach(list::add);
        return list;
    }

    private static Set<String> stringSet(JsonNode node) {
        Set<String> set = new HashSet<>();
        for (JsonNode item : array(node)) set.add(item.asText());
        return set;
    }

    private static Map<String, Integer> counts(List<String> levels) {
        Map<String, Integer> map = new LinkedHashMap<>();
        for (String level : levels) map.put(level, 0);
        return map;
    }

    private static void addCount(Map<String, Integer> map, String level) {
        map.put(level, map.getOrDefault(level, 0) + 1);
    }

    private static String value(JsonNode node, String key, String fallback) {
        JsonNode v = node == null ? null : node.get(key);
        return v == null || v.isNull() ? fallback : v.asText(fallback);
    }

    private static void printCounts(String title, Map<String, Integer> counts, List<String> levels) {
        System.out.println("\n========== " + title + " ==========");
        for (String level : levels) System.out.println(level + ": " + counts.get(level));
    }

    private static String esc(Object value) {
        if (value == null) return "";
        return value.toString().replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;");
    }

    private static String rows(List<Map<String, Object>> items, List<String> fields, String empty) {
        if (items.isEmpty()) return "<tr><td colspan=\"" + fields.size()
                + "\" class=\"empty\">" + esc(empty) + "</td></tr>";
        StringBuilder out = new StringBuilder();
        for (Map<String, Object> item : items) {
            out.append("<tr>");
            for (String field : fields) {
                Object v = item.get(field);
                if ("whitelisted".equals(field))
                    v = Boolean.TRUE.equals(v) ? "白名单放行" : "需要处理";
                out.append("<td>").append(esc(v)).append("</td>");
            }
            out.append("</tr>");
        }
        return out.toString();
    }

    private static String summary(Map<String, Integer> counts, List<String> levels) {
        StringBuilder out = new StringBuilder();
        for (String level : levels)
            out.append("<tr><td>").append(esc(level)).append("</td><td>")
                    .append(counts.get(level)).append("</td></tr>");
        return out.toString();
    }

    private static String buildHtml(Map<String, Integer> tc, Map<String, Integer> sc,
                                    List<Map<String, Object>> ti, List<Map<String, Object>> si,
                                    JsonNode errors, boolean blocked) {
        List<Map<String, Object>> main = new ArrayList<>(), mediumLow = new ArrayList<>();
        for (Map<String, Object> item : ti) {
            String level = String.valueOf(item.get("severity"));
            if ("MEDIUM".equals(level) || "LOW".equals(level)) mediumLow.add(item);
            else main.add(item);
        }

        StringBuilder errorHtml = new StringBuilder();
        for (JsonNode error : array(errors))
            errorHtml.append("<li>").append(esc(value(error, "message", error.toString())))
                    .append("</li>");
        if (errorHtml.isEmpty()) errorHtml.append("<li>无扫描错误</li>");

        int high = tc.get("CRITICAL") + tc.get("HIGH");
        String status = blocked ? "安全检测不通过，禁止部署" : "安全检测通过，可以部署";
        String cssStatus = blocked ? "failed" : "passed";

        return """
                <!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8">
                <meta name="viewport" content="width=device-width, initial-scale=1.0">
                <title>综合安全检测报告</title>
                <style>
                *{box-sizing:border-box}body{margin:0;padding:28px 2%;font-family:"Microsoft YaHei",Arial,sans-serif;background:#f5f7fa;color:#344054}
                .container{width:96%;max-width:1800px;margin:auto}h1{color:#263445}
                h2{margin-top:30px;border-left:4px solid #9aafc5;padding-left:10px;color:#34495e}
                .subtitle{color:#7b8794;margin-bottom:24px}.status{padding:18px 22px;border-radius:8px;font-weight:bold;margin:20px 0;background:#eaf3ed;color:#477457;border:1px solid #d5e7da}
                .status.failed{background:#f8eded;color:#985858;border-color:#ecdada}
                .cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:14px}
                .card{background:#fff;padding:18px;border:1px solid #e8edf2;border-radius:8px}
                .number{font-size:28px;font-weight:bold;margin-top:8px;color:#526b83}
                .table-wrap{width:100%;overflow-x:auto;margin-top:12px;background:#fff;border:1px solid #e5eaf0;border-radius:8px}
                table{width:100%;min-width:1000px;border-collapse:collapse;font-size:13px;overflow-wrap:anywhere}
                th,td{padding:12px 10px;border:1px solid #e7ebf0;text-align:center;vertical-align:middle;line-height:1.6}
                th{background:#eaf0f5;color:#46586a;white-space:nowrap}tr:nth-child(even){background:#f8fafc}
                .empty{text-align:center;color:#7b8794;padding:22px}.fold-section{margin-top:14px;border:1px solid #e1e7ee;border-radius:8px;background:#fff;overflow:hidden}
                summary{padding:14px 18px;cursor:pointer;color:#52677d;background:#edf2f6;font-weight:600;text-align:center}
                .fold-content{padding:0 12px 12px}ul{background:#fff;padding:18px 18px 18px 38px;border:1px solid #e8edf2;border-radius:8px}
                .footer{color:#8a95a3;margin-top:28px;font-size:12px;text-align:center}
                </style></head><body><div class="container">
                <h1>综合安全检测报告</h1>
                <div class="subtitle">由 Jenkins 流水线自动生成，包含 Semgrep 源代码扫描与 Trivy 镜像漏洞扫描结果。</div>
                <div class="status %s">%s</div>
                <div class="cards">
                <div class="card">Trivy 漏洞总数<div class="number">%d</div></div>
                <div class="card">Semgrep 问题总数<div class="number">%d</div></div>
                <div class="card">Trivy 高危及严重漏洞<div class="number">%d</div></div>
                <div class="card">Semgrep ERROR<div class="number">%d</div></div></div>
                <h2>一、Trivy 镜像漏洞统计</h2><div class="table-wrap"><table><tr><th>漏洞等级</th><th>数量</th></tr>%s</table></div>
                <h2>二、Trivy 漏洞详情</h2><div class="table-wrap"><table><tr><th>漏洞编号</th><th>等级</th><th>软件包</th><th>当前版本</th><th>修复版本</th><th>处理状态</th></tr>%s</table></div>
                <details class="fold-section"><summary>展开 MEDIUM 和 LOW 漏洞详情（共 %d 项）</summary>
                <div class="fold-content"><div class="table-wrap"><table><tr><th>漏洞编号</th><th>等级</th><th>软件包</th><th>当前版本</th><th>修复版本</th><th>处理状态</th></tr>%s</table></div></div></details>
                <h2>三、Semgrep 源代码问题统计</h2><div class="table-wrap"><table><tr><th>问题等级</th><th>数量</th></tr>%s</table></div>
                <h2>四、Semgrep 问题详情</h2><div class="table-wrap"><table><tr><th>规则编号</th><th>等级</th><th>文件</th><th>行号</th><th>问题描述</th><th>修复建议</th><th>处理状态</th></tr>%s</table></div>
                <h2>五、Semgrep 扫描错误</h2><ul>%s</ul>
                <div class="footer">报告由 SecurityReportAnalyzer.java 自动生成。</div></div></body></html>
                """.formatted(cssStatus, status, ti.size(), si.size(), high, sc.get("ERROR"),
                summary(tc, TRIVY_LEVELS),
                rows(main, List.of("id","severity","package","version","fixed_version","whitelisted"), "未发现严重、高危或其他等级漏洞"),
                mediumLow.size(),
                rows(mediumLow, List.of("id","severity","package","version","fixed_version","whitelisted"), "未发现 MEDIUM 和 LOW 等级漏洞"),
                summary(sc, SEMGREP_LEVELS),
                rows(si, List.of("rule","severity","file","line","message","fix","whitelisted"), "未发现源代码问题"),
                errorHtml);
    }
}
