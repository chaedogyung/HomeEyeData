package com.homeeyedata.entity;

import com.homeeyedata.security.SecureIdGenerator;
import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;

import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;

/**
 * 관리자 콘솔에서 수행된 모든 주요 변경/보안 조치 이력을 추적하는 감사 로그 테이블({@code admin_audit_log})입니다.
 */
@Entity
@Table(
        name = "admin_audit_log",
        indexes = {
                @Index(name = "idx_admin_audit_created", columnList = "created_at"),
                @Index(name = "idx_admin_audit_admin", columnList = "admin_email")
        }
)
@Getter
@Setter
public class AdminAuditLog {

    @Id
    @Column(name = "id", nullable = false, updatable = false, length = 36, columnDefinition = "CHAR(36)")
    private String id;

    @Column(name = "admin_email", nullable = false, length = 100)
    private String adminEmail;

    @Column(name = "action_type", nullable = false, length = 40)
    private String actionType;

    @Column(name = "target_type", nullable = false, length = 40)
    private String targetType;

    @Column(name = "target_id", length = 128)
    private String targetId;

    @Column(name = "summary", nullable = false, length = 300)
    private String summary;

    @Column(name = "client_ip", length = 64)
    private String clientIp;

    @Column(name = "created_at", nullable = false, updatable = false, columnDefinition = "DATETIME")
    private LocalDateTime createdAt;

    @PrePersist
    protected void onCreate() {
        if (this.id == null || this.id.isBlank()) {
            this.id = SecureIdGenerator.newAdminAuditId();
        }
        this.createdAt = LocalDateTime.now().truncatedTo(ChronoUnit.SECONDS);
    }
}
