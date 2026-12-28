package com.homeeyedata.security;

import java.util.Locale;
import java.util.Set;

/**
 * 홈 CCTV 계정 탈취의 가장 흔한 원인인 초기/단순 비밀번호 및 유출 비밀번호 재사용을 차단하는 검증기입니다.
 * <ul>
 *     <li>최소 8자 ~ 최대 128자</li>
 *     <li>영문 대/소문자, 숫자, 특수문자 중 3종 이상 조합 필수</li>
 *     <li>흔한 취약 비밀번호 블랙리스트 차단 (12345678, password, admin1234 등)</li>
 *     <li>동일 문자 4회 이상 연속 반복 및 아이디/이메일 앞부분 포함 차단</li>
 * </ul>
 */
public final class PasswordSecurityValidator {

    private static final int MIN_LENGTH = 8;
    private static final int MAX_LENGTH = 128;

    private static final Set<String> WEAK_PASSWORDS = Set.of(
            "12345678", "123456789", "1234567890", "00000000", "11111111",
            "password", "password1", "password123", "passw0rd", "p@ssw0rd",
            "admin123", "admin1234", "admin!234", "qwerty123", "qwerty1234",
            "homeeye123", "homeeye1234", "cctv1234", "abcd1234", "qwer1234",
            "qwer1234!", "asdf1234", "zxcv1234", "iloveyou", "welcome1"
    );

    private PasswordSecurityValidator() {
    }

    public static void validateOrThrow(String rawPassword, String emailOrId) {
        if (rawPassword == null || rawPassword.length() < MIN_LENGTH || rawPassword.length() > MAX_LENGTH) {
            throw new IllegalArgumentException("비밀번호는 8자 이상 128자 이하로 설정해 주세요.");
        }
        String lower = rawPassword.toLowerCase(Locale.ROOT);
        if (WEAK_PASSWORDS.contains(lower)) {
            throw new IllegalArgumentException("보안에 매우 취약한 비밀번호입니다. 다른 비밀번호를 사용해 주세요.");
        }
        if (hasFourConsecutiveSameChars(rawPassword)) {
            throw new IllegalArgumentException("동일한 문자를 4회 이상 연속 사용할 수 없습니다.");
        }
        if (emailOrId != null && !emailOrId.isBlank()) {
            String localPart = emailOrId.trim().toLowerCase(Locale.ROOT);
            int at = localPart.indexOf('@');
            if (at > 0) {
                localPart = localPart.substring(0, at);
            }
            if (localPart.length() >= 4 && lower.contains(localPart)) {
                throw new IllegalArgumentException("비밀번호에 아이디 또는 이메일 계정을 포함할 수 없습니다.");
            }
        }

        int categories = 0;
        if (rawPassword.chars().anyMatch(Character::isLowerCase)) categories++;
        if (rawPassword.chars().anyMatch(Character::isUpperCase)) categories++;
        if (rawPassword.chars().anyMatch(Character::isDigit)) categories++;
        if (rawPassword.chars().anyMatch(c -> !Character.isLetterOrDigit(c))) categories++;

        if (categories < 3) {
            throw new IllegalArgumentException("비밀번호는 영문 대문자, 소문자, 숫자, 특수문자 중 최소 3가지 이상 조합해야 합니다.");
        }
    }

    private static boolean hasFourConsecutiveSameChars(String s) {
        int streak = 1;
        for (int i = 1; i < s.length(); i++) {
            if (s.charAt(i) == s.charAt(i - 1)) {
                streak++;
                if (streak >= 4) return true;
            } else {
                streak = 1;
            }
        }
        return false;
    }
}
