package com.homeeyedata.entity;

import com.homeeyedata.security.SecureIdGenerator;
import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;
import lombok.ToString;
import org.hibernate.annotations.OnDelete;
import org.hibernate.annotations.OnDeleteAction;

import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;

/**
 * 기기별 리프레시 토큰(SHA-256 해시)과 현재 발급된 액세스 JWT 식별자(jti)를 관리하는 테이블입니다.
 * 분실 기기 원격 로그아웃, 모든 기기 로그아웃 시 즉시 토큰을 서버 측에서 무효화할 수 있습니다.
 */
@Entity
@Table(
        name = "user_refresh_token",
        uniqueConstraints = {
                @UniqueConstraint(name = "uk_refresh_token_hash", columnNames = "token_hash")
        },
        indexes = {
                @Index(name = "idx_refresh_token_user_revoked", columnList = "user_id, revoked"),
                @Index(name = "idx_refresh_token_access_jti", columnList = "access_jti"),
                @Index(name = "idx_refresh_token_user_device", columnList = "user_id, device_id")
        }
)
@Getter
@Setter
@ToString(exclude = {"users", "tokenHash"})
public class UserRefreshToken {

    @Id
    @Column(name = "id", nullable = false, updatable = false, length = 36, columnDefinition = "CHAR(36)")
    private String id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "user_id", nullable = false, columnDefinition = "CHAR(36)", foreignKey = @ForeignKey(name = "fk_refresh_token_user"))
    @OnDelete(action = OnDeleteAction.CASCADE)
    private Users users;

    @Column(name = "device_id", nullable = false, length = 128)
    private String deviceId;

    @Column(name = "token_hash", nullable = false, length = 64)
    private String tokenHash;

    @Column(name = "access_jti", nullable = false, length = 36)
    private String accessJti;

    @Column(name = "client_ip", length = 64)
    private String clientIp;

    @Column(name = "expires_at", nullable = false, columnDefinition = "DATETIME")
    private LocalDateTime expiresAt;

    @Column(name = "revoked", nullable = false)
    private boolean revoked = false;

    @Column(name = "revoked_at", columnDefinition = "DATETIME")
    private LocalDateTime revokedAt;

    @Column(name = "created_at", nullable = false, updatable = false, columnDefinition = "DATETIME")
    private LocalDateTime createdAt;

    @Column(name = "updated_at", nullable = false, columnDefinition = "DATETIME")
    private LocalDateTime updatedAt;

    @PrePersist
    protected void onCreate() {
        if (this.id == null || this.id.isBlank()) {
            this.id = SecureIdGenerator.newRefreshTokenId();
        }
        LocalDateTime now = LocalDateTime.now().truncatedTo(ChronoUnit.SECONDS);
        this.createdAt = now;
        this.updatedAt = now;
    }

    @PreUpdate
    protected void onUpdate() {
        this.updatedAt = LocalDateTime.now().truncatedTo(ChronoUnit.SECONDS);
    }
}
