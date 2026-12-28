package com.homeeyedata.security;

import java.security.SecureRandom;

/**
 * 순차 증가 숫자(AUTO_INCREMENT 1, 2, 3...) 대신 예측·열거(Enumeration/IDOR)가 불가능한
 * 암호학적 난수 기반 고정 36자리(CHAR(36)) 식별자 생성기입니다.
 *
 * <p>형식: {@code <4자리 접두사(3문자+_)> + <128비트 SecureRandom 32자리 16진수>} = 총 36자</p>
 * <ul>
 *     <li>사용자(users): {@code usr_...}</li>
 *     <li>등록 기기(user_device): {@code dev_...}</li>
 *     <li>접속 감사 로그(device_access_log): {@code log_...}</li>
 *     <li>리프레시 토큰(user_refresh_token): {@code rtk_...}</li>
 * </ul>
 */
public final class SecureIdGenerator {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private SecureIdGenerator() {
    }

    public static String newUserId() {
        return generate("usr_");
    }

    public static String newDevicePk() {
        return generate("dev_");
    }

    public static String newAccessLogId() {
        return generate("log_");
    }

    public static String newRefreshTokenId() {
        return generate("rtk_");
    }

    public static String newTicketId() {
        return generate("tkt_");
    }

    public static String newNoticeId() {
        return generate("ntc_");
    }

    public static String newAdminAuditId() {
        return generate("aud_");
    }

    private static String generate(String prefix) {
        byte[] bytes = new byte[16]; // 128-bit cryptographic entropy
        SECURE_RANDOM.nextBytes(bytes);

        char[] out = new char[prefix.length() + 32];
        for (int i = 0; i < prefix.length(); i++) {
            out[i] = prefix.charAt(i);
        }
        int pos = prefix.length();
        for (byte b : bytes) {
            out[pos++] = HEX[(b >>> 4) & 0x0F];
            out[pos++] = HEX[b & 0x0F];
        }
        return new String(out);
    }
}
