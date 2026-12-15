package com.homeeyedata.entity;

import com.homeeyedata.constant.AccessEventType;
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
 * CCTV 카메라 송출 및 뷰어 접속/중계 전환 이력을 기록하는 보안 감사(Audit) 테이블입니다.
 * 기기가 나중에 삭제되어도 이력이 보존되도록 user_device_id 는 ON DELETE SET NULL 과
 * device_name_snapshot 을 함께 저장합니다.
 */
@Entity
@Table(
        name = "device_access_log",
        indexes = {
                @Index(name = "idx_access_log_user_created", columnList = "user_id, created_at"),
                @Index(name = "idx_access_log_device", columnList = "user_device_id")
        }
)
@Getter
@Setter
@ToString(exclude = {"users", "userDevice"})
public class DeviceAccessLog {

    @Id
    @Column(name = "id", nullable = false, updatable = false, length = 36, columnDefinition = "CHAR(36)")
    private String id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "user_id", nullable = false, columnDefinition = "CHAR(36)", foreignKey = @ForeignKey(name = "fk_access_log_user"))
    @OnDelete(action = OnDeleteAction.CASCADE)
    private Users users;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "user_device_id", nullable = true, columnDefinition = "CHAR(36)", foreignKey = @ForeignKey(name = "fk_access_log_device"))
    @OnDelete(action = OnDeleteAction.SET_NULL)
    private UserDevice userDevice;

    @Column(name = "device_id", nullable = false, length = 128)
    private String deviceId;

    @Column(name = "device_name_snapshot", nullable = false, length = 100)
    private String deviceNameSnapshot;

    @Enumerated(EnumType.STRING)
    @Column(name = "event_type", nullable = false, length = 30)
    private AccessEventType eventType;

    @Column(name = "connection_mode", nullable = false, length = 30)
    private String connectionMode;

    @Column(name = "client_ip", length = 64)
    private String clientIp;

    @Column(name = "created_at", nullable = false, updatable = false, columnDefinition = "DATETIME")
    private LocalDateTime createdAt;

    @PrePersist
    protected void onCreate() {
        if (this.id == null || this.id.isBlank()) {
            this.id = SecureIdGenerator.newAccessLogId();
        }
        this.createdAt = LocalDateTime.now().truncatedTo(ChronoUnit.SECONDS);
    }
}
