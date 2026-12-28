package com.homeeyedata.controller;

import com.homeeyedata.dto.DeviceLookupDto;
import com.homeeyedata.dto.RefreshTokenRequestDto;
import com.homeeyedata.entity.Users;
import com.homeeyedata.repository.UsersRepository;
import com.homeeyedata.security.JwtTokenProvider;
import com.homeeyedata.security.PasswordSecurityValidator;
import com.homeeyedata.service.UserRefreshTokenService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
public class AuthTokenController {

    private final UserRefreshTokenService refreshTokenService;
    private final JwtTokenProvider jwtTokenProvider;
    private final UsersRepository usersRepository;
    private final PasswordEncoder passwordEncoder;

    /**
     * 현재 액세스 JWT가 서명/만료/원격 로그아웃(revoked) 검증을 모두 통과한 활성 상태인지 확인합니다.
     */
    @PostMapping("/validate")
    public ResponseEntity<Map<String, Object>> validate() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated() || "anonymousUser".equals(auth.getPrincipal())) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("authenticated", false));
        }
        return ResponseEntity.ok(Map.of("authenticated", true));
    }

    /**
     * 현재 세션의 액세스/리프레시 토큰을 DB에서 즉시 무효화합니다.
     */
    @PostMapping("/logout")
    public ResponseEntity<?> logout(@RequestBody(required = false) RefreshTokenRequestDto dto,
                                    HttpServletRequest request) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated() || "anonymousUser".equals(auth.getPrincipal())) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Unauthorized");
        }

        String jti = extractCurrentJti(request);
        String refreshToken = dto != null ? dto.getRefreshToken() : null;
        refreshTokenService.revokeCurrentToken(auth.getName(), jti, refreshToken);
        return ResponseEntity.ok(Map.of("message", "로그아웃 처리되었습니다."));
    }

    /**
     * 로그인된 계정의 모든 기기 토큰을 즉시 원격 무효화합니다.
     */
    @PostMapping("/logout-all")
    public ResponseEntity<?> logoutAll() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated() || "anonymousUser".equals(auth.getPrincipal())) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Unauthorized");
        }

        int revokedCount = refreshTokenService.revokeAllTokens(auth.getName());
        return ResponseEntity.ok(Map.of(
                "message", "모든 기기에서 원격 로그아웃되었습니다.",
                "revokedCount", revokedCount
        ));
    }

    /**
     * 특정 기기의 토큰만 즉시 원격 무효화합니다 (기기 분실/차단 대응).
     */
    @PostMapping("/logout-device")
    public ResponseEntity<?> logoutDevice(@RequestBody DeviceLookupDto dto) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated() || "anonymousUser".equals(auth.getPrincipal())) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Unauthorized");
        }
        if (dto == null || dto.getDeviceId() == null || dto.getDeviceId().isBlank()) {
            return ResponseEntity.badRequest().body("Device ID is required");
        }

        int revokedCount = refreshTokenService.revokeDeviceTokens(auth.getName(), dto.getDeviceId());
        return ResponseEntity.ok(Map.of(
                "message", "선택한 기기가 원격 로그아웃되었습니다.",
                "revokedCount", revokedCount
        ));
    }

    /**
     * 현재 비밀번호를 검증한 뒤 강력한 비밀번호 정책을 통과한 새 비밀번호로 변경하고,
     * 보안을 위해 기존 모든 기기 세션을 즉시 무효화합니다.
     */
    @PostMapping("/change-password")
    public ResponseEntity<Map<String, Object>> changePassword(@RequestBody Map<String, String> body) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated() || "anonymousUser".equals(auth.getPrincipal())) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("message", "로그인이 필요합니다."));
        }
        String currentPassword = body != null ? body.get("currentPassword") : null;
        String newPassword = body != null ? body.get("newPassword") : null;
        if (currentPassword == null || currentPassword.isBlank() || newPassword == null || newPassword.isBlank()) {
            return ResponseEntity.badRequest().body(Map.of("message", "현재 비밀번호와 새 비밀번호를 모두 입력해 주세요."));
        }

        Users user = usersRepository.findByEmail(auth.getName());
        if (user == null) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("message", "사용자 계정을 찾을 수 없습니다."));
        }
        if ("GOOGLE".equalsIgnoreCase(user.getProvider())) {
            return ResponseEntity.badRequest().body(Map.of("message", "Google 소셜 로그인 계정은 Google 계정 설정에서 비밀번호를 변경해 주세요."));
        }
        if (!passwordEncoder.matches(currentPassword, user.getPassword())) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("message", "현재 비밀번호가 일치하지 않습니다."));
        }
        if (passwordEncoder.matches(newPassword, user.getPassword())) {
            return ResponseEntity.badRequest().body(Map.of("message", "새 비밀번호는 기존 비밀번호와 다르게 설정해 주세요."));
        }

        try {
            PasswordSecurityValidator.validateOrThrow(newPassword, user.getEmail());
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(Map.of("message", e.getMessage()));
        }

        user.setPassword(passwordEncoder.encode(newPassword));
        usersRepository.save(user);
        int revoked = refreshTokenService.revokeAllTokens(user.getEmail());

        return ResponseEntity.ok(Map.of(
                "message", "비밀번호가 안전하게 변경되었습니다. 보안을 위해 다시 로그인해 주세요.",
                "revokedCount", revoked
        ));
    }

    private String extractCurrentJti(HttpServletRequest request) {
        String bearer = request.getHeader("Authorization");
        if (StringUtils.hasText(bearer) && bearer.startsWith("Bearer ")) {
            String token = bearer.substring(7);
            try {
                return jwtTokenProvider.getTokenId(token);
            } catch (Exception ignored) {
            }
        }
        return null;
    }
}
