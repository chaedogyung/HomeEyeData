package com.homeeyedata.controller;

import com.homeeyedata.entity.Users;
import com.homeeyedata.repository.UsersRepository;
import com.homeeyedata.service.AdminDataService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/**
 * 일반 HomeEye 고객이 문제제기·사용법 문의·불만·요구사항·민원을 접수하고,
 * 본인 문의 내역 및 공개 공지사항/FAQ를 조회할 수 있는 API 컨트롤러입니다.
 */
@RestController
@RequestMapping("/api/support")
@RequiredArgsConstructor
public class SupportPublicController {

    private final AdminDataService adminDataService;
    private final UsersRepository usersRepository;

    @GetMapping("/notices")
    public ResponseEntity<?> getPublishedNotices() {
        return ResponseEntity.ok(adminDataService.listNotices(true));
    }

    @GetMapping("/tickets/my")
    public ResponseEntity<?> getMyTickets(Authentication authentication) {
        if (authentication == null || !authentication.isAuthenticated()) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("message", "로그인이 필요합니다."));
        }
        return ResponseEntity.ok(adminDataService.listMyTickets(authentication.getName()));
    }

    @PostMapping("/tickets")
    public ResponseEntity<?> submitTicket(@RequestBody Map<String, String> body, Authentication authentication) {
        if (authentication == null || !authentication.isAuthenticated()) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("message", "로그인이 필요합니다."));
        }
        Users user = usersRepository.findByEmail(authentication.getName());
        try {
            Map<String, Object> created = adminDataService.createTicket(
                    authentication.getName(),
                    user != null ? user.getNickname() : "고객",
                    body.get("category"),
                    body.get("priority"),
                    body.get("title"),
                    body.get("content"),
                    body.get("deviceInfo"),
                    body.get("clientIp"),
                    null
            );
            return ResponseEntity.status(HttpStatus.CREATED).body(created);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(Map.of("message", e.getMessage()));
        }
    }
}
