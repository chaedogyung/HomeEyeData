package com.homeeyedata.security;

import org.springframework.stereotype.Component;

import java.util.Locale;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 크리덴셜 스터핑 및 무차별 대입(Brute-Force) 로그인 공격을 차단하는 계정·IP 잠금 가드입니다.
 * - 동일 계정(이메일/아이디) 또는 동일 IP에서 5회 연속 로그인 실패 시 15분간 로그인 차단
 * - 로그인 성공 시 실패 이력 즉시 초기화
 */
@Component
public class LoginAttemptGuard {

    public static final int MAX_FAILED_ATTEMPTS = 5;
    public static final long LOCK_DURATION_MS = 15L * 60L * 1000L; // 15분

    private static final class AttemptState {
        int failures;
        long lockedUntilMs;
    }

    private final ConcurrentHashMap<String, AttemptState> accountAttempts = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, AttemptState> ipAttempts = new ConcurrentHashMap<>();

    public long getRemainingLockSeconds(String account, String clientIp) {
        long now = System.currentTimeMillis();
        long accRem = remainingLockSec(accountAttempts, normalize(account), now);
        long ipRem = remainingLockSec(ipAttempts, normalize(clientIp), now);
        return Math.max(accRem, ipRem);
    }

    public boolean isLocked(String account, String clientIp) {
        return getRemainingLockSeconds(account, clientIp) > 0;
    }

    /**
     * 로그인 실패를 기록하고, 이번 실패로 잠금이 발동했는지 여부를 반환합니다.
     */
    public boolean recordFailure(String account, String clientIp) {
        long now = System.currentTimeMillis();
        boolean accLocked = increment(accountAttempts, normalize(account), now);
        boolean ipLocked = increment(ipAttempts, normalize(clientIp), now);
        return accLocked || ipLocked;
    }

    public void recordSuccess(String account, String clientIp) {
        String acc = normalize(account);
        if (!acc.isEmpty()) accountAttempts.remove(acc);
        String ip = normalize(clientIp);
        if (!ip.isEmpty()) ipAttempts.remove(ip);
    }

    public void resetAll() {
        accountAttempts.clear();
        ipAttempts.clear();
    }

    private long remainingLockSec(ConcurrentHashMap<String, AttemptState> map, String key, long now) {
        if (key.isEmpty()) return 0L;
        AttemptState st = map.get(key);
        if (st == null) return 0L;
        synchronized (st) {
            if (st.lockedUntilMs > now) {
                return Math.max(1L, (st.lockedUntilMs - now + 999L) / 1000L);
            }
            if (st.lockedUntilMs > 0 && st.lockedUntilMs <= now) {
                st.failures = 0;
                st.lockedUntilMs = 0L;
            }
            return 0L;
        }
    }

    private boolean increment(ConcurrentHashMap<String, AttemptState> map, String key, long now) {
        if (key.isEmpty()) return false;
        AttemptState st = map.computeIfAbsent(key, k -> new AttemptState());
        synchronized (st) {
            if (st.lockedUntilMs > 0 && st.lockedUntilMs <= now) {
                st.failures = 0;
                st.lockedUntilMs = 0L;
            }
            st.failures++;
            if (st.failures >= MAX_FAILED_ATTEMPTS) {
                st.lockedUntilMs = now + LOCK_DURATION_MS;
                return true;
            }
            return false;
        }
    }

    private static String normalize(String raw) {
        return raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
    }
}
