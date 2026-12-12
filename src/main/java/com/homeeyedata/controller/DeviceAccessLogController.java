package com.homeeyedata.controller;

import com.homeeyedata.dto.DeviceAccessLogCreateDto;
import com.homeeyedata.dto.DeviceAccessLogDto;
import com.homeeyedata.service.DeviceAccessLogService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/**
 * 인증된 사용자의 CCTV 카메라 송출 및 뷰어 접속 이력을 저장·조회하는 REST 컨트롤러입니다.
 * HomeEye BFF 서버와 시그널링 핸들러에서만 내부 호출됩니다.
 */
@RestController
@RequestMapping("/api/logs")
@RequiredArgsConstructor
public class DeviceAccessLogController {

    private final DeviceAccessLogService accessLogService;

    /**
     * 카메라 송출 시작/종료, 뷰어 입장/퇴장, 서버 중계 전환 이벤트를 기록합니다.
     */
    @PostMapping
    public ResponseEntity<String> recordLog(@RequestBody DeviceAccessLogCreateDto dto) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated() || "anonymousUser".equals(auth.getPrincipal())) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Unauthorized");
        }
        accessLogService.recordEvent(auth.getName(), dto);
        return ResponseEntity.ok("OK");
    }

    /**
     * 로그인된 계정의 최근 CCTV 접속·송출 이력(최대 30건)을 반환합니다.
     */
    @PostMapping("/recent")
    public ResponseEntity<?> getRecentLogs() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated() || "anonymousUser".equals(auth.getPrincipal())) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Unauthorized");
        }
        List<DeviceAccessLogDto> logs = accessLogService.getRecentLogs(auth.getName());
        return ResponseEntity.ok(logs);
    }
}
