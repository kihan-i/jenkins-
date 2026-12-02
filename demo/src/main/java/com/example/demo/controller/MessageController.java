package com.example.demo.controller;

import org.springframework.web.bind.annotation.*;

import jakarta.servlet.http.HttpServletRequest;

//import java.sql.Statement;
import java.sql.Connection;
import java.sql.ResultSet;
import java.util.*;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;

@RestController
@RequestMapping("/api/messages")
public class MessageController {

    private final AtomicLong idGenerator = new AtomicLong(1);
    // 1. 修复了泛型缺失
    private final List<Map<String, Object>> messages = new CopyOnWriteArrayList<>();

    public MessageController() {
        messages.add(createItem("买牛奶和鸡蛋", false));
        messages.add(createItem("完成今天的待办整理", true));
    }

    private Map<String, Object> createItem(String title, boolean done) {
        Map<String, Object> item = new LinkedHashMap<>();
        item.put("id", idGenerator.getAndIncrement());
        item.put("title", title);
        item.put("done", done);
        return item;
    }

// 仅用于测试 Semgrep SQL 注入扫描规则，不要在生产或联调时调用
    // @GetMapping("/sqli-test")
    // public String testSqli(HttpServletRequest request, Connection connection) throws Exception {
    //     String userInput = request.getParameter("id");

    //     Statement stmt = connection.createStatement();
    //     ResultSet rs = stmt.executeQuery(
    //         "SELECT * FROM users WHERE id = '" + userInput + "'"
    //     );
    //     return rs.toString();
    // }



    @GetMapping
    // 1. 修复了泛型缺失
    public List<Map<String, Object>> list() {
        return messages;
    }

    @PostMapping
    public Map<String, Object> add(@RequestBody Map<String, String> body) {
        String title = body.getOrDefault("title", "").trim();
        if (title.isEmpty()) {
            throw new IllegalArgumentException("内容不能为空");
        }
        Map<String, Object> item = createItem(title, false);
        messages.add(item);
        return item;
    }

    @PatchMapping("/{id}/toggle")
    public Map<String, Object> toggle(@PathVariable long id) {
        for (Map<String, Object> item : messages) {
            // 2. 修复了 Long 的 == 比较问题，使用 Objects.equals
            if (Objects.equals(item.get("id"), id)) {
                boolean current = (Boolean) item.get("done");
                item.put("done", !current);
                return item;
            }
        }
        throw new NoSuchElementException("未找到对应记录");
    }

    @DeleteMapping("/{id}")
    public Map<String, Object> delete(@PathVariable long id) {
        // 2. 修复了 Long 的 == 比较问题，使用 Objects.equals
        messages.removeIf(item -> Objects.equals(item.get("id"), id));
        return Map.of("deleted", id);
    }
}
