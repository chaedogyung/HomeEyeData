package com.homeeyedata.entity;

import com.homeeyedata.constant.TicketCategory;
import com.homeeyedata.constant.TicketPriority;
import com.homeeyedata.constant.TicketStatus;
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
 * 고객 문제제기·사용법 문의·불만사항·기능 요구사항·민원제기 통합 관리 테이블({@code support_ticket}) 엔티티입니다.
 */
@Entity
@Table(
        name = "support_ticket",
        indexes = {
                @Index(name = "idx_ticket_status_created", columnList = "status, created_at"),
                @Index(name = "idx_ticket_category", columnList = "category"),
                @Index(name = "idx_ticket_user", columnList = "user_id")
        }
)
@Getter
@Setter
@ToString(exclude = "users")
public class SupportTicket {

    @Id
    @Column(name = "id", nullable = false, updatable = false, length = 36, columnDefinition = "CHAR(36)")
    private String id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "user_id", nullable = true, columnDefinition = "CHAR(36)", foreignKey = @ForeignKey(name = "fk_ticket_user"))
    @OnDelete(action = OnDeleteAction.SET_NULL)
    private Users users;

    @Column(name = "reporter_email", nullable = false, length = 100)
    private String reporterEmail;

    @Column(name = "reporter_nickname", length = 50)
    private String reporterNickname;

    @Enumerated(EnumType.STRING)
    @Column(name = "category", nullable = false, length = 20)
    private TicketCategory category;

    @Enumerated(EnumType.STRING)
    @Column(name = "priority", nullable = false, length = 20)
    private TicketPriority priority;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 20)
    private TicketStatus status;

    @Column(name = "title", nullable = false, length = 200)
    private String title;

    @Column(name = "content", nullable = false, columnDefinition = "TEXT")
    private String content;

    @Column(name = "device_info", length = 200)
    private String deviceInfo;

    @Column(name = "client_ip", length = 64)
    private String clientIp;

    @Column(name = "admin_reply", columnDefinition = "TEXT")
    private String adminReply;

    @Column(name = "internal_memo", columnDefinition = "TEXT")
    private String internalMemo;

    @Column(name = "assigned_admin_email", length = 100)
    private String assignedAdminEmail;

    @Column(name = "replied_at", columnDefinition = "DATETIME")
    private LocalDateTime repliedAt;

    @Column(name = "created_at", nullable = false, updatable = false, columnDefinition = "DATETIME")
    private LocalDateTime createdAt;

    @Column(name = "updated_at", nullable = false, columnDefinition = "DATETIME")
    private LocalDateTime updatedAt;

    @PrePersist
    protected void onCreate() {
        if (this.id == null || this.id.isBlank()) {
            this.id = SecureIdGenerator.newTicketId();
        }
        if (this.status == null) {
            this.status = TicketStatus.OPEN;
        }
        if (this.priority == null) {
            this.priority = TicketPriority.NORMAL;
        }
        if (this.category == null) {
            this.category = TicketCategory.ETC;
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
