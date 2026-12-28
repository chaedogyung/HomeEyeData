package com.homeeyedata.controller;

import com.homeeyedata.dto.GoogleOAuthLoginDto;
import com.homeeyedata.dto.RefreshTokenRequestDto;
import com.homeeyedata.dto.UserLoginDto;
import com.homeeyedata.dto.UserFormDto;
import com.homeeyedata.entity.Users;
import com.homeeyedata.security.LoginAttemptGuard;
import com.homeeyedata.security.PasswordSecurityValidator;
import com.homeeyedata.service.AdminDataService;
import com.homeeyedata.service.UserRefreshTokenService;
import com.homeeyedata.service.UserService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.validation.BindingResult;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.annotation.*;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/users")
@RequiredArgsConstructor // 핵심 해결책: final 필드의 생성자를 자동으로 만들어줍니다!
public class UserController {

    private final UserService userService;
    private final PasswordEncoder passwordEncoder;
    private final UserRefreshTokenService userRefreshTokenService;
    private final AuthenticationManager authenticationManager; // 시큐리티 인증 매니저 주입
    private final LoginAttemptGuard loginAttemptGuard;
    private final AdminDataService adminDataService;

    @Value("${homeeye.internal-api.secret}")
    private String internalApiSecret;

    @PostMapping(value = "/new")
    public ResponseEntity<?> createUser(@Valid @RequestBody UserFormDto userFormDto, BindingResult bindingResult) {

        // 1.Dto의 제약 조건(notblank, email등)을 위반한 에러가 있는지 확인
        if (bindingResult.hasErrors()) {
            Map<String, String> errorMap = new HashMap<>();

            // 발생한 모든 에러를 순회하며 "필드명: 에러메시지" 형태로 Map에 담습니다.
            for (FieldError error : bindingResult.getFieldErrors()) {
                errorMap.put(error.getField(), error.getDefaultMessage());
            }

            // 400 Bad Request 상태 코드와 함께 에러 내역을 JSON으로 반환합니다.
            return new ResponseEntity<>(errorMap, HttpStatus.BAD_REQUEST);
        }

        // 2. 강력한 비밀번호 정책 검증 (초기/단순/유출 취약 비밀번호 차단)
        try {
            PasswordSecurityValidator.validateOrThrow(userFormDto.getPassword(), userFormDto.getEmail());
            Users users = Users.createUser(userFormDto, passwordEncoder);
            userService.saveUser(users);

            return new ResponseEntity<>("회원가입이 성공적으로 완료되었습니다.", HttpStatus.CREATED);
        } catch (IllegalArgumentException | IllegalStateException e) {
            return new ResponseEntity<>(e.getMessage(), HttpStatus.BAD_REQUEST);
        }
    }

    // 로그인 API (기기별 리프레시 토큰 DB 저장 + jti 연동 액세스 JWT 발급 + 5회 실패 15분 계정/IP 잠금)
    @PostMapping("/login")
    public ResponseEntity<Map<String, String>> login(@RequestBody UserLoginDto loginDto) {
        String email = loginDto != null && loginDto.getEmail() != null ? loginDto.getEmail().trim() : "";
        String clientIp = loginDto != null ? loginDto.getClientIp() : null;

        long lockSec = loginAttemptGuard.getRemainingLockSeconds(email, clientIp);
        if (lockSec > 0) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .body(Map.of("message", "로그인 연속 실패로 계정이 일시 잠겼습니다. " + ((lockSec + 59) / 60) + "분 후 다시 시도해 주세요."));
        }

        try {
            Authentication authentication = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(email, loginDto != null ? loginDto.getPassword() : ""));

            loginAttemptGuard.recordSuccess(email, clientIp);

            UserRefreshTokenService.TokenPair pair = userRefreshTokenService.issueTokens(
                    authentication.getName(),
                    loginDto.getDeviceId(),
                    clientIp
            );

            Map<String, String> response = new HashMap<>();
            response.put("token", pair.accessToken());
            response.put("refreshToken", pair.refreshToken());
            response.put("message", "로그인 성공");

            return new ResponseEntity<>(response, HttpStatus.OK);

        } catch (AuthenticationException e) {
            boolean lockedNow = loginAttemptGuard.recordFailure(email, clientIp);
            if (lockedNow) {
                adminDataService.recordAudit(email.isBlank() ? "unknown" : email, "LOGIN_LOCKED", "AUTH", email,
                        "5회 연속 로그인 실패로 15분간 계정/IP 자동 잠금 발동", clientIp);
                return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                        .body(Map.of("message", "5회 연속 로그인 실패로 15분간 로그인이 제한됩니다."));
            }
            Map<String, String> errorResponse = new HashMap<>();
            errorResponse.put("message", "이메일 또는 비밀번호가 일치하지 않습니다.");
            return new ResponseEntity<>(errorResponse, HttpStatus.UNAUTHORIZED);
        }
    }

    // Google OAuth 로그인/자동회원가입 API (HomeEye BFF 내부 공유 시크릿 검증 필수)
    @PostMapping("/oauth/google")
    public ResponseEntity<Map<String, String>> googleOAuthLogin(
            @RequestHeader(value = "X-HomeEye-Internal-Secret", required = false) String providedSecret,
            @Valid @RequestBody GoogleOAuthLoginDto dto,
            BindingResult bindingResult) {
        if (!isValidInternalSecret(providedSecret)) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body(Map.of("message", "내부 인증에 실패했습니다."));
        }
        if (bindingResult.hasErrors()) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                    .body(Map.of("message", "유효하지 않은 Google 로그인 요청입니다."));
        }

        try {
            Users user = userService.findOrCreateGoogleUser(dto.getProviderId(), dto.getEmail(), dto.getNickname());
            UserRefreshTokenService.TokenPair pair = userRefreshTokenService.issueTokens(
                    user.getEmail(),
                    dto.getDeviceId(),
                    dto.getClientIp()
            );

            Map<String, String> response = new HashMap<>();
            response.put("token", pair.accessToken());
            response.put("refreshToken", pair.refreshToken());
            response.put("email", user.getEmail());
            response.put("nickname", user.getNickname());
            response.put("message", "Google 로그인 성공");
            return ResponseEntity.ok(response);
        } catch (IllegalStateException e) {
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body(Map.of("message", e.getMessage()));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                    .body(Map.of("message", e.getMessage()));
        }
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

    // 리프레시 토큰 회전(Rotation) 및 액세스 토큰 재발급 API
    @PostMapping("/refresh")
    public ResponseEntity<Map<String, String>> refresh(@RequestBody RefreshTokenRequestDto dto) {
        if (dto == null || dto.getRefreshToken() == null || dto.getRefreshToken().isBlank()) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("message", "유효하지 않은 리프레시 토큰입니다."));
        }
        return userRefreshTokenService.rotateTokens(dto.getRefreshToken(), dto.getDeviceId(), dto.getClientIp())
                .map(pair -> ResponseEntity.ok(Map.of(
                        "token", pair.accessToken(),
                        "refreshToken", pair.refreshToken()
                )))
                .orElseGet(() -> ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                        .body(Map.of("message", "만료되었거나 로그아웃된 토큰입니다.")));
    }
}
