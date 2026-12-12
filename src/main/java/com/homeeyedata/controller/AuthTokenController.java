package com.homeeyedata.controller;

import com.homeeyedata.dto.DeviceLookupDto;
import com.homeeyedata.dto.RefreshTokenRequestDto;
import com.homeeyedata.security.JwtTokenProvider;
import com.homeeyedata.service.UserRefreshTokenService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
public class AuthTokenController {

    private final UserRefreshTokenService refreshTokenService;
    private final JwtTokenProvider jwtTokenProvider;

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
