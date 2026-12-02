package com.example.demo.controller;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
public class MessageController {

    @GetMapping("/api/message")
    public Map<String, String> getMessage() {
        return Map.of(
                "title", "Jenkins 流水线测试成功！",
                "message", "这条数据由 Spring Boot 后端接口返回。",
                "status", "success"
        );
    }

    @GetMapping("/api/health")
    public Map<String, String> health() {
        return Map.of("status", "UP");
    }
}
