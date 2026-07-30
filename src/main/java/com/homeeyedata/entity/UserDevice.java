package com.homeeyedata.entity;

import com.homeeyedata.constant.DeviceRole;
import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;
import lombok.ToString;

import java.time.LocalDateTime;

@Entity
@Table(name = "user_device")
@Getter
@Setter
@ToString(exclude = "users")
public class UserDevice {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "user_id", nullable = false)
    private Users users;

    @Column(name = "device_id", nullable = false, unique = true)
    private String deviceId; // e.g. UUID stored in localStorage

    @Column(name = "device_name", nullable = false)
    private String deviceName; // e.g. "My Phone", "Living Room Camera"

    @Enumerated(EnumType.STRING)
    @Column(name = "device_role", nullable = false)
    private DeviceRole deviceRole;

    @Column(name = "created_at", nullable = false, updatable = false)
    private LocalDateTime createdAt;

    @Column(name = "updated_at", nullable = false)
    private LocalDateTime updatedAt;

    @PrePersist
    protected void onCreate() {
        this.createdAt = LocalDateTime.now();
        this.updatedAt = LocalDateTime.now();
    }

    @PreUpdate
    protected void onUpdate() {
        this.updatedAt = LocalDateTime.now();
    }
}
