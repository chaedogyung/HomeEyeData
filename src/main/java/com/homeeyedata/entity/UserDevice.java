package com.homeeyedata.entity;

import com.homeeyedata.constant.DeviceRole;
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
 * 사용자 계정에 등록된 카메라/뷰어 기기 테이블({@code user_device}) 엔티티입니다.
 * - {@code uk_user_device_device_id}(기기 ID 유니크), {@code idx_user_device_user_role}(계정+역할 복합 인덱스)를 적용했습니다.
 * - {@code fk_user_device_user} 외래키에 {@code ON DELETE CASCADE} 를 명시하고 시간 컬럼을 {@code DATETIME} 으로 통일했습니다.
 */
@Entity
@Table(
        name = "user_device",
        uniqueConstraints = {
                @UniqueConstraint(name = "uk_user_device_device_id", columnNames = "device_id")
        },
        indexes = {
                @Index(name = "idx_user_device_user_role", columnList = "user_id, device_role")
        }
)
@Getter
@Setter
@ToString(exclude = "users")
public class UserDevice {

    @Id
    @Column(name = "id", nullable = false, updatable = false, length = 36, columnDefinition = "CHAR(36)")
    private String id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "user_id", nullable = false, columnDefinition = "CHAR(36)", foreignKey = @ForeignKey(name = "fk_user_device_user"))
    @OnDelete(action = OnDeleteAction.CASCADE)
    private Users users;

    @Column(name = "device_id", nullable = false, length = 128)
    private String deviceId;

    @Column(name = "device_name", nullable = false, length = 100)
    private String deviceName;

    @Enumerated(EnumType.STRING)
    @Column(name = "device_role", nullable = false)
    private DeviceRole deviceRole;

    @Column(name = "created_at", nullable = false, updatable = false, columnDefinition = "DATETIME")
    private LocalDateTime createdAt;

    @Column(name = "updated_at", nullable = false, columnDefinition = "DATETIME")
    private LocalDateTime updatedAt;

    @PrePersist
    protected void onCreate() {
        if (this.id == null || this.id.isBlank()) {
            this.id = SecureIdGenerator.newDevicePk();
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
