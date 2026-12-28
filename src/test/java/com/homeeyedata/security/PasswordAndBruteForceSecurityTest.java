package com.homeeyedata.security;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class PasswordAndBruteForceSecurityTest {

    @Test
    @DisplayName("PasswordSecurityValidator: 취약·단순·이메일포함·반복문자 비밀번호 차단 및 강력 비밀번호 허용")
    void passwordPolicyValidation() {
        assertThrows(IllegalArgumentException.class, () -> PasswordSecurityValidator.validateOrThrow("12345678", "u@test.com"));
        assertThrows(IllegalArgumentException.class, () -> PasswordSecurityValidator.validateOrThrow("admin1234", "u@test.com"));
        assertThrows(IllegalArgumentException.class, () -> PasswordSecurityValidator.validateOrThrow("OnlyLetters", "u@test.com"));
        assertThrows(IllegalArgumentException.class, () -> PasswordSecurityValidator.validateOrThrow("aaaa1234!", "u@test.com"));
        assertThrows(IllegalArgumentException.class, () -> PasswordSecurityValidator.validateOrThrow("Myuser1234!", "myuser@test.com"));

        assertDoesNotThrow(() -> PasswordSecurityValidator.validateOrThrow("HomeEye!2026#", "tester@example.com"));
    }

    @Test
    @DisplayName("LoginAttemptGuard: 5회 연속 로그인 실패 시 15분 계정/IP 잠금 및 성공 시 초기화")
    void bruteForceLockoutAndReset() {
        LoginAttemptGuard guard = new LoginAttemptGuard();
        String email = "victim@homeeye.com";
        String ip = "203.0.113.10";

        for (int i = 1; i <= 4; i++) {
            assertFalse(guard.recordFailure(email, ip));
            assertFalse(guard.isLocked(email, ip));
        }
        assertTrue(guard.recordFailure(email, ip));
        assertTrue(guard.isLocked(email, ip));
        assertTrue(guard.getRemainingLockSeconds(email, ip) > 0);

        // 성공 시 즉시 잠금/실패 이력 초기화
        guard.recordSuccess(email, ip);
        assertFalse(guard.isLocked(email, ip));
    }
}
