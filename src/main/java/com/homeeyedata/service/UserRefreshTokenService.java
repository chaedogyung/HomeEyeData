package com.homeeyedata.service;

import com.homeeyedata.entity.UserRefreshToken;
import com.homeeyedata.entity.Users;
import com.homeeyedata.repository.UserRefreshTokenRepository;
import com.homeeyedata.repository.UsersRepository;
import com.homeeyedata.security.JwtTokenProvider;
import com.homeeyedata.security.XssDecode;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Service
@Transactional
@RequiredArgsConstructor
public class UserRefreshTokenService {

    private final UserRefreshTokenRepository refreshTokenRepository;
    private final UsersRepository usersRepository;
    private final JwtTokenProvider jwtTokenProvider;
    private final SecureRandom secureRandom = new SecureRandom();

    public record TokenPair(String accessToken, String refreshToken) {
    }

    /**
     * 로그인 시 기기별 리프레시 토큰(SHA-256 해시)과 jti 가 연결된 액세스 JWT 를 발급합니다.
     * 동일 기기의 기존 활성 토큰은 즉시 무효화하여 기기당 1개의 활성 토큰을 유지합니다.
     */
    public TokenPair issueTokens(String email, String rawDeviceId, String rawClientIp) {
        Users user = usersRepository.findByEmail(email);
        if (user == null) {
            throw new IllegalArgumentException("User not found");
        }

        String deviceId = normalizeDeviceId(rawDeviceId);
        String clientIp = sanitizeIp(rawClientIp);
        LocalDateTime now = LocalDateTime.now().truncatedTo(ChronoUnit.SECONDS);

        List<UserRefreshToken> existing = refreshTokenRepository.findByUsersAndDeviceIdAndRevokedFalse(user, deviceId);
        for (UserRefreshToken prev : existing) {
            prev.setRevoked(true);
            prev.setRevokedAt(now);
        }

        String jti = UUID.randomUUID().toString();
        String rawRefreshToken = generateOpaqueRefreshToken();
        String accessToken = jwtTokenProvider.createToken(user.getEmail(), jti);

        UserRefreshToken entity = new UserRefreshToken();
        entity.setUsers(user);
        entity.setDeviceId(deviceId);
        entity.setTokenHash(sha256Hex(rawRefreshToken));
        entity.setAccessJti(jti);
        entity.setClientIp(clientIp);
        entity.setExpiresAt(now.plusSeconds(jwtTokenProvider.getRefreshTokenValidTimeMs() / 1000L));
        entity.setRevoked(false);
        refreshTokenRepository.save(entity);

        return new TokenPair(accessToken, rawRefreshToken);
    }

    /**
     * 유효한 리프레시 토큰으로 새 액세스/리프레시 토큰을 회전(Rotation) 발급합니다.
     */
    public Optional<TokenPair> rotateTokens(String rawRefreshToken, String rawDeviceId, String rawClientIp) {
        if (rawRefreshToken == null || rawRefreshToken.isBlank()) {
            return Optional.empty();
        }

        Optional<UserRefreshToken> tokenOpt = refreshTokenRepository.findByTokenHash(sha256Hex(rawRefreshToken));
        if (tokenOpt.isEmpty()) {
            return Optional.empty();
        }

        UserRefreshToken stored = tokenOpt.get();
        LocalDateTime now = LocalDateTime.now().truncatedTo(ChronoUnit.SECONDS);
        if (stored.isRevoked() || stored.getExpiresAt().isBefore(now)) {
            return Optional.empty();
        }

        if (rawDeviceId != null && !rawDeviceId.isBlank() && !stored.getDeviceId().equals(rawDeviceId.trim())) {
            return Optional.empty();
        }

        String newJti = UUID.randomUUID().toString();
        String newRawRefresh = generateOpaqueRefreshToken();
        String newAccessToken = jwtTokenProvider.createToken(stored.getUsers().getEmail(), newJti);

        stored.setTokenHash(sha256Hex(newRawRefresh));
        stored.setAccessJti(newJti);
        stored.setClientIp(sanitizeIp(rawClientIp));
        stored.setExpiresAt(now.plusSeconds(jwtTokenProvider.getRefreshTokenValidTimeMs() / 1000L));
        refreshTokenRepository.save(stored);

        return Optional.of(new TokenPair(newAccessToken, newRawRefresh));
    }

    /**
     * 액세스 JWT 의 jti 가 서버 DB에서 아직 무효화(revoked)되지 않았는지 확인합니다.
     */
    @Transactional(readOnly = true)
    public boolean isAccessTokenActive(String jti) {
        if (jti == null || jti.isBlank()) {
            return true;
        }
        return refreshTokenRepository.existsByAccessJtiAndRevokedFalseAndExpiresAtAfter(
                jti, LocalDateTime.now().truncatedTo(ChronoUnit.SECONDS));
    }

    /**
     * 현재 세션(jti 또는 refreshToken)만 로그아웃(무효화)합니다.
     */
    public void revokeCurrentToken(String email, String jti, String rawRefreshToken) {
        LocalDateTime now = LocalDateTime.now().truncatedTo(ChronoUnit.SECONDS);

        if (jti != null && !jti.isBlank()) {
            refreshTokenRepository.findByAccessJti(jti).ifPresent(t -> {
                if (t.getUsers().getEmail().equalsIgnoreCase(email) && !t.isRevoked()) {
                    t.setRevoked(true);
                    t.setRevokedAt(now);
                }
            });
        }
        if (rawRefreshToken != null && !rawRefreshToken.isBlank()) {
            refreshTokenRepository.findByTokenHash(sha256Hex(rawRefreshToken)).ifPresent(t -> {
                if (t.getUsers().getEmail().equalsIgnoreCase(email) && !t.isRevoked()) {
                    t.setRevoked(true);
                    t.setRevokedAt(now);
                }
            });
        }
    }

    /**
     * 특정 기기의 모든 활성 토큰을 즉시 원격 무효화합니다.
     */
    public int revokeDeviceTokens(String email, String deviceId) {
        if (deviceId == null || deviceId.isBlank()) {
            return 0;
        }
        Users user = usersRepository.findByEmail(email);
        if (user == null) {
            return 0;
        }
        LocalDateTime now = LocalDateTime.now().truncatedTo(ChronoUnit.SECONDS);
        List<UserRefreshToken> active = refreshTokenRepository.findByUsersAndDeviceIdAndRevokedFalse(user, deviceId.trim());
        for (UserRefreshToken token : active) {
            token.setRevoked(true);
            token.setRevokedAt(now);
        }
        return active.size();
    }

    /**
     * 계정의 모든 기기 토큰을 즉시 원격 무효화합니다 ("모든 기기 로그아웃").
     */
    public int revokeAllTokens(String email) {
        Users user = usersRepository.findByEmail(email);
        if (user == null) {
            return 0;
        }
        LocalDateTime now = LocalDateTime.now().truncatedTo(ChronoUnit.SECONDS);
        List<UserRefreshToken> active = refreshTokenRepository.findByUsersAndRevokedFalse(user);
        for (UserRefreshToken token : active) {
            token.setRevoked(true);
            token.setRevokedAt(now);
        }
        return active.size();
    }

    private String generateOpaqueRefreshToken() {
        byte[] bytes = new byte[48];
        secureRandom.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private String sha256Hex(String value) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private String normalizeDeviceId(String rawDeviceId) {
        if (rawDeviceId == null || rawDeviceId.isBlank()) {
            return "unknown-" + UUID.randomUUID();
        }
        String trimmed = rawDeviceId.trim();
        return trimmed.length() > 128 ? trimmed.substring(0, 128) : trimmed;
    }

    private String sanitizeIp(String rawIp) {
        if (rawIp == null || rawIp.isBlank()) {
            return null;
        }
        String cleaned = XssDecode.cleanXss(rawIp);
        if (cleaned == null || cleaned.isBlank()) {
            return null;
        }
        return cleaned.length() > 64 ? cleaned.substring(0, 64) : cleaned;
    }
}
