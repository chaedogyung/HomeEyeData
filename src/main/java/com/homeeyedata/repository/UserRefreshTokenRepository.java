package com.homeeyedata.repository;

import com.homeeyedata.entity.UserRefreshToken;
import com.homeeyedata.entity.Users;
import org.springframework.data.jpa.repository.JpaRepository;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

/**
 * 기기별 리프레시 토큰({@code user_refresh_token}) 및 액세스 JWT jti 무효화 상태 관리 리포지토리입니다.
 */
public interface UserRefreshTokenRepository extends JpaRepository<UserRefreshToken, String> {
    /** SHA-256 해시된 리프레시 토큰으로 토큰 레코드를 조회합니다 (회전 재발급·로그아웃용). */
    Optional<UserRefreshToken> findByTokenHash(String tokenHash);

    /** 액세스 JWT의 고유 ID(jti)로 연결된 토큰 레코드를 조회합니다. */
    Optional<UserRefreshToken> findByAccessJti(String accessJti);

    /** 액세스 JWT의 jti가 무효화되지 않았고 만료 전인 활성 상태인지 즉시 검증합니다. */
    boolean existsByAccessJtiAndRevokedFalseAndExpiresAtAfter(String accessJti, LocalDateTime now);

    /** 계정의 모든 활성 토큰 목록을 조회합니다 (모든 기기 원격 로그아웃용). */
    List<UserRefreshToken> findByUsersAndRevokedFalse(Users users);

    /** 특정 계정의 특정 기기에 발급된 활성 토큰 목록을 조회합니다 (기기별 원격 로그아웃/삭제용). */
    List<UserRefreshToken> findByUsersAndDeviceIdAndRevokedFalse(Users users, String deviceId);

    /** 관리자용: 전체 리프레시 토큰 세션 최신순 조회 */
    List<UserRefreshToken> findTop200ByOrderByCreatedAtDesc();

    /** 관리자용: 특정 사용자의 전체 리프레시 토큰 세션 조회 */
    List<UserRefreshToken> findByUsersOrderByCreatedAtDesc(Users users);

    /** 관리자용: 활성 세션 수 집계 */
    long countByRevokedFalseAndExpiresAtAfter(LocalDateTime now);
}
