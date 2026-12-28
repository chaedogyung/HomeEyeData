package com.homeeyedata.controller;

import com.homeeyedata.constant.Role;
import com.homeeyedata.dto.UserLoginDto;
import com.homeeyedata.entity.Users;
import com.homeeyedata.repository.UsersRepository;
import com.homeeyedata.security.LoginAttemptGuard;
import com.homeeyedata.service.AdminDataService;
import com.homeeyedata.service.UserRefreshTokenService;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.web.bind.annotation.*;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.NoSuchElementException;

/**
 * HomeEyeAdmin 전용 내부 데이터 API 컨트롤러입니다.
 * <p>보안 이중 검증:</p>
 * <ol>
 *     <li>{@code X-HomeEye-Internal-Secret} 상수 시간 비교 검증 (외부 직접 호출 차단)</li>
 *     <li>인증된 JWT 주체(email)의 DB 역할이 반드시 {@link Role#ADMIN} 인지 매 요청 검증</li>
 * </ol>
 */
@RestController
@RequestMapping("/api/admin")
@RequiredArgsConstructor
public class AdminDataController {

    private final AdminDataService adminDataService;
    private final UsersRepository usersRepository;
    private final AuthenticationManager authenticationManager;
    private final UserRefreshTokenService userRefreshTokenService;
    private final LoginAttemptGuard loginAttemptGuard;

    @Value("${homeeye.internal-api.secret}")
    private String internalApiSecret;

    /**
     * 관리자 전용 로그인 API — 비밀번호 인증 + Role.ADMIN 검증 통과 시에만 토큰 발급
     */
    @PostMapping("/auth/login")
    public ResponseEntity<Map<String, Object>> adminLogin(
            @RequestHeader(value = "X-HomeEye-Internal-Secret", required = false) String providedSecret,
            @RequestBody UserLoginDto loginDto) {
        if (!isValidInternalSecret(providedSecret)) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body(Map.of("message", "내부 인증에 실패했습니다."));
        }
        if (loginDto == null || loginDto.getEmail() == null || loginDto.getPassword() == null) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                    .body(Map.of("message", "이메일과 비밀번호를 입력해 주세요."));
        }

        String email = loginDto.getEmail().trim();
        String clientIp = loginDto.getClientIp();
        long lockSec = loginAttemptGuard.getRemainingLockSeconds(email, clientIp);
        if (lockSec > 0) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .body(Map.of("message", "관리자 로그인 연속 실패로 일시 잠겼습니다. " + ((lockSec + 59) / 60) + "분 후 다시 시도해 주세요."));
        }

        try {
            Authentication auth = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(email, loginDto.getPassword()));

            Users user = usersRepository.findByEmail(auth.getName());
            if (user == null || user.getRole() != Role.ADMIN) {
                loginAttemptGuard.recordFailure(email, clientIp);
                adminDataService.recordAudit(email, "ADMIN_LOGIN_DENIED", "ADMIN", email,
                        "비관리자 계정의 관리자 콘솔 로그인 시도 차단", clientIp);
                return ResponseEntity.status(HttpStatus.FORBIDDEN)
                        .body(Map.of("message", "관리자(ADMIN) 권한이 없는 계정입니다."));
            }

            loginAttemptGuard.recordSuccess(email, clientIp);

            UserRefreshTokenService.TokenPair pair = userRefreshTokenService.issueTokens(
                    user.getEmail(),
                    loginDto.getDeviceId() != null ? loginDto.getDeviceId() : "admin-console",
                    clientIp
            );

            adminDataService.recordAudit(user.getEmail(), "ADMIN_LOGIN", "ADMIN", user.getId(),
                    "관리자 콘솔 로그인 성공", clientIp);

            Map<String, Object> body = new LinkedHashMap<>();
            body.put("token", pair.accessToken());
            body.put("refreshToken", pair.refreshToken());
            body.put("email", user.getEmail());
            body.put("nickname", user.getNickname());
            body.put("role", user.getRole().name());
            return ResponseEntity.ok(body);
        } catch (AuthenticationException e) {
            boolean lockedNow = loginAttemptGuard.recordFailure(email, clientIp);
            if (lockedNow) {
                adminDataService.recordAudit(email, "ADMIN_LOGIN_LOCKED", "ADMIN", email,
                        "관리자 계정 5회 연속 로그인 실패로 15분 잠금", clientIp);
                return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                        .body(Map.of("message", "5회 연속 실패로 15분간 관리자 로그인이 잠겼습니다."));
            }
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("message", "이메일 또는 비밀번호가 일치하지 않습니다."));
        }
    }

    @GetMapping("/dashboard")
    public ResponseEntity<?> dashboard(
            @RequestHeader(value = "X-HomeEye-Internal-Secret", required = false) String secret,
            Authentication authentication) {
        Users admin = verifyAdmin(secret, authentication);
        if (admin == null) return forbidden();
        return ResponseEntity.ok(adminDataService.getDashboardSummary());
    }

    @GetMapping("/users")
    public ResponseEntity<?> listUsers(
            @RequestHeader(value = "X-HomeEye-Internal-Secret", required = false) String secret,
            @RequestParam(required = false) String keyword,
            @RequestParam(required = false) String role,
            @RequestParam(required = false) String provider,
            Authentication authentication) {
        if (verifyAdmin(secret, authentication) == null) return forbidden();
        return ResponseEntity.ok(adminDataService.listUsers(keyword, role, provider));
    }

    @GetMapping("/users/{userId}")
    public ResponseEntity<?> getUserDetail(
            @RequestHeader(value = "X-HomeEye-Internal-Secret", required = false) String secret,
            @PathVariable String userId,
            Authentication authentication) {
        if (verifyAdmin(secret, authentication) == null) return forbidden();
        return adminDataService.getUserDetail(userId)
                .<ResponseEntity<?>>map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.status(HttpStatus.NOT_FOUND)
                        .body(Map.of("message", "회원을 찾을 수 없습니다.")));
    }

    @PutMapping("/users/{userId}/role")
    public ResponseEntity<?> updateUserRole(
            @RequestHeader(value = "X-HomeEye-Internal-Secret", required = false) String secret,
            @RequestHeader(value = "X-Admin-Client-Ip", required = false) String clientIp,
            @PathVariable String userId,
            @RequestBody Map<String, String> body,
            Authentication authentication) {
        Users admin = verifyAdmin(secret, authentication);
        if (admin == null) return forbidden();
        try {
            return ResponseEntity.ok(adminDataService.updateUserRole(
                    userId, body.get("role"), admin.getEmail(), clientIp));
        } catch (NoSuchElementException e) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("message", e.getMessage()));
        } catch (IllegalArgumentException | IllegalStateException e) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(Map.of("message", e.getMessage()));
        }
    }

    @PostMapping("/users/{userId}/force-logout")
    public ResponseEntity<?> forceLogoutUser(
            @RequestHeader(value = "X-HomeEye-Internal-Secret", required = false) String secret,
            @RequestHeader(value = "X-Admin-Client-Ip", required = false) String clientIp,
            @PathVariable String userId,
            Authentication authentication) {
        Users admin = verifyAdmin(secret, authentication);
        if (admin == null) return forbidden();
        try {
            int revoked = adminDataService.forceLogoutUser(userId, admin.getEmail(), clientIp);
            return ResponseEntity.ok(Map.of("revokedCount", revoked, "message", "전체 기기 강제 로그아웃이 완료되었습니다."));
        } catch (NoSuchElementException e) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("message", e.getMessage()));
        }
    }

    @GetMapping("/devices")
    public ResponseEntity<?> listDevices(
            @RequestHeader(value = "X-HomeEye-Internal-Secret", required = false) String secret,
            @RequestParam(required = false) String keyword,
            @RequestParam(required = false) String role,
            Authentication authentication) {
        if (verifyAdmin(secret, authentication) == null) return forbidden();
        return ResponseEntity.ok(adminDataService.listDevices(keyword, role));
    }

    @DeleteMapping("/devices/{devicePk}")
    public ResponseEntity<?> deleteDevice(
            @RequestHeader(value = "X-HomeEye-Internal-Secret", required = false) String secret,
            @RequestHeader(value = "X-Admin-Client-Ip", required = false) String clientIp,
            @PathVariable String devicePk,
            Authentication authentication) {
        Users admin = verifyAdmin(secret, authentication);
        if (admin == null) return forbidden();
        try {
            adminDataService.deleteDevice(devicePk, admin.getEmail(), clientIp);
            return ResponseEntity.ok(Map.of("message", "기기가 삭제되고 관련 세션이 무효화되었습니다."));
        } catch (NoSuchElementException e) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("message", e.getMessage()));
        }
    }

    @GetMapping("/logs")
    public ResponseEntity<?> listAccessLogs(
            @RequestHeader(value = "X-HomeEye-Internal-Secret", required = false) String secret,
            @RequestParam(required = false) String keyword,
            @RequestParam(required = false) String eventType,
            Authentication authentication) {
        if (verifyAdmin(secret, authentication) == null) return forbidden();
        return ResponseEntity.ok(adminDataService.listAccessLogs(keyword, eventType));
    }

    @GetMapping("/sessions")
    public ResponseEntity<?> listSessions(
            @RequestHeader(value = "X-HomeEye-Internal-Secret", required = false) String secret,
            @RequestParam(required = false) String keyword,
            @RequestParam(defaultValue = "false") boolean activeOnly,
            Authentication authentication) {
        if (verifyAdmin(secret, authentication) == null) return forbidden();
        return ResponseEntity.ok(adminDataService.listSessions(keyword, activeOnly));
    }

    @PostMapping("/sessions/{sessionId}/revoke")
    public ResponseEntity<?> revokeSession(
            @RequestHeader(value = "X-HomeEye-Internal-Secret", required = false) String secret,
            @RequestHeader(value = "X-Admin-Client-Ip", required = false) String clientIp,
            @PathVariable String sessionId,
            Authentication authentication) {
        Users admin = verifyAdmin(secret, authentication);
        if (admin == null) return forbidden();
        try {
            adminDataService.revokeSession(sessionId, admin.getEmail(), clientIp);
            return ResponseEntity.ok(Map.of("message", "해당 세션이 즉시 만료되었습니다."));
        } catch (NoSuchElementException e) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("message", e.getMessage()));
        }
    }

    @GetMapping("/tickets")
    public ResponseEntity<?> listTickets(
            @RequestHeader(value = "X-HomeEye-Internal-Secret", required = false) String secret,
            @RequestParam(required = false) String keyword,
            @RequestParam(required = false) String category,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) String priority,
            Authentication authentication) {
        if (verifyAdmin(secret, authentication) == null) return forbidden();
        return ResponseEntity.ok(adminDataService.listTickets(keyword, category, status, priority));
    }

    @GetMapping("/tickets/{ticketId}")
    public ResponseEntity<?> getTicket(
            @RequestHeader(value = "X-HomeEye-Internal-Secret", required = false) String secret,
            @PathVariable String ticketId,
            Authentication authentication) {
        if (verifyAdmin(secret, authentication) == null) return forbidden();
        return adminDataService.getTicket(ticketId)
                .<ResponseEntity<?>>map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.status(HttpStatus.NOT_FOUND)
                        .body(Map.of("message", "민원/문의를 찾을 수 없습니다.")));
    }

    @PostMapping("/tickets")
    public ResponseEntity<?> createTicketAsAdmin(
            @RequestHeader(value = "X-HomeEye-Internal-Secret", required = false) String secret,
            @RequestHeader(value = "X-Admin-Client-Ip", required = false) String clientIp,
            @RequestBody Map<String, String> body,
            Authentication authentication) {
        Users admin = verifyAdmin(secret, authentication);
        if (admin == null) return forbidden();
        try {
            Map<String, Object> created = adminDataService.createTicket(
                    body.get("reporterEmail"),
                    body.get("reporterNickname"),
                    body.get("category"),
                    body.get("priority"),
                    body.get("title"),
                    body.get("content"),
                    body.get("deviceInfo"),
                    clientIp,
                    admin.getEmail()
            );
            return ResponseEntity.status(HttpStatus.CREATED).body(created);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(Map.of("message", e.getMessage()));
        }
    }

    @PutMapping("/tickets/{ticketId}/reply")
    public ResponseEntity<?> replyTicket(
            @RequestHeader(value = "X-HomeEye-Internal-Secret", required = false) String secret,
            @RequestHeader(value = "X-Admin-Client-Ip", required = false) String clientIp,
            @PathVariable String ticketId,
            @RequestBody Map<String, String> body,
            Authentication authentication) {
        Users admin = verifyAdmin(secret, authentication);
        if (admin == null) return forbidden();
        try {
            Map<String, Object> updated = adminDataService.replyAndUpdateTicket(
                    ticketId,
                    body.get("status"),
                    body.get("priority"),
                    body.get("adminReply"),
                    body.get("internalMemo"),
                    admin.getEmail(),
                    clientIp
            );
            return ResponseEntity.ok(updated);
        } catch (NoSuchElementException e) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("message", e.getMessage()));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(Map.of("message", e.getMessage()));
        }
    }

    @DeleteMapping("/tickets/{ticketId}")
    public ResponseEntity<?> deleteTicket(
            @RequestHeader(value = "X-HomeEye-Internal-Secret", required = false) String secret,
            @RequestHeader(value = "X-Admin-Client-Ip", required = false) String clientIp,
            @PathVariable String ticketId,
            Authentication authentication) {
        Users admin = verifyAdmin(secret, authentication);
        if (admin == null) return forbidden();
        try {
            adminDataService.deleteTicket(ticketId, admin.getEmail(), clientIp);
            return ResponseEntity.ok(Map.of("message", "민원/문의가 삭제되었습니다."));
        } catch (NoSuchElementException e) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("message", e.getMessage()));
        }
    }

    @GetMapping("/notices")
    public ResponseEntity<?> listNotices(
            @RequestHeader(value = "X-HomeEye-Internal-Secret", required = false) String secret,
            Authentication authentication) {
        if (verifyAdmin(secret, authentication) == null) return forbidden();
        return ResponseEntity.ok(adminDataService.listNotices(false));
    }

    @PostMapping("/notices")
    public ResponseEntity<?> createNotice(
            @RequestHeader(value = "X-HomeEye-Internal-Secret", required = false) String secret,
            @RequestHeader(value = "X-Admin-Client-Ip", required = false) String clientIp,
            @RequestBody Map<String, Object> body,
            Authentication authentication) {
        Users admin = verifyAdmin(secret, authentication);
        if (admin == null) return forbidden();
        try {
            Map<String, Object> created = adminDataService.createNotice(
                    asString(body.get("category")),
                    asString(body.get("title")),
                    asString(body.get("content")),
                    asBoolean(body.get("pinned"), false),
                    asBoolean(body.get("published"), true),
                    admin.getEmail(),
                    clientIp
            );
            return ResponseEntity.status(HttpStatus.CREATED).body(created);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(Map.of("message", e.getMessage()));
        }
    }

    @PutMapping("/notices/{noticeId}")
    public ResponseEntity<?> updateNotice(
            @RequestHeader(value = "X-HomeEye-Internal-Secret", required = false) String secret,
            @RequestHeader(value = "X-Admin-Client-Ip", required = false) String clientIp,
            @PathVariable String noticeId,
            @RequestBody Map<String, Object> body,
            Authentication authentication) {
        Users admin = verifyAdmin(secret, authentication);
        if (admin == null) return forbidden();
        try {
            Map<String, Object> updated = adminDataService.updateNotice(
                    noticeId,
                    asString(body.get("category")),
                    asString(body.get("title")),
                    asString(body.get("content")),
                    body.containsKey("pinned") ? asBoolean(body.get("pinned"), false) : null,
                    body.containsKey("published") ? asBoolean(body.get("published"), true) : null,
                    admin.getEmail(),
                    clientIp
            );
            return ResponseEntity.ok(updated);
        } catch (NoSuchElementException e) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("message", e.getMessage()));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(Map.of("message", e.getMessage()));
        }
    }

    @DeleteMapping("/notices/{noticeId}")
    public ResponseEntity<?> deleteNotice(
            @RequestHeader(value = "X-HomeEye-Internal-Secret", required = false) String secret,
            @RequestHeader(value = "X-Admin-Client-Ip", required = false) String clientIp,
            @PathVariable String noticeId,
            Authentication authentication) {
        Users admin = verifyAdmin(secret, authentication);
        if (admin == null) return forbidden();
        try {
            adminDataService.deleteNotice(noticeId, admin.getEmail(), clientIp);
            return ResponseEntity.ok(Map.of("message", "공지사항이 삭제되었습니다."));
        } catch (NoSuchElementException e) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("message", e.getMessage()));
        }
    }

    @GetMapping("/audit-logs")
    public ResponseEntity<?> listAuditLogs(
            @RequestHeader(value = "X-HomeEye-Internal-Secret", required = false) String secret,
            Authentication authentication) {
        if (verifyAdmin(secret, authentication) == null) return forbidden();
        return ResponseEntity.ok(adminDataService.listAdminAuditLogs());
    }

    private Users verifyAdmin(String providedSecret, Authentication authentication) {
        if (!isValidInternalSecret(providedSecret) || authentication == null || !authentication.isAuthenticated()) {
            return null;
        }
        String email = authentication.getName();
        if (email == null || email.isBlank()) {
            return null;
        }
        Users user = usersRepository.findByEmail(email);
        if (user == null || user.getRole() != Role.ADMIN) {
            return null;
        }
        return user;
    }

    private boolean isValidInternalSecret(String provided) {
        if (provided == null || internalApiSecret == null || internalApiSecret.isBlank()) {
            return false;
        }
        return MessageDigest.isEqual(
                provided.getBytes(StandardCharsets.UTF_8),
                internalApiSecret.getBytes(StandardCharsets.UTF_8)
        );
    }

    private ResponseEntity<Map<String, String>> forbidden() {
        return ResponseEntity.status(HttpStatus.FORBIDDEN)
                .body(Map.of("message", "관리자(ADMIN) 권한 또는 내부 인증이 필요합니다."));
    }

    private static String asString(Object v) {
        return v == null ? null : String.valueOf(v);
    }

    private static boolean asBoolean(Object v, boolean fallback) {
        if (v instanceof Boolean b) return b;
        if (v instanceof String s) return Boolean.parseBoolean(s);
        return fallback;
    }
}
