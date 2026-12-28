package com.homeeyedata.entity;

import com.homeeyedata.constant.NoticeCategory;
import com.homeeyedata.security.SecureIdGenerator;
import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;

import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;

/**
 * 공지사항·사용법 가이드·FAQ·보안 공지 관리 테이블({@code system_notice}) 엔티티입니다.
 */
@Entity
@Table(
        name = "system_notice",
        indexes = {
                @Index(name = "idx_notice_published_pinned", columnList = "published, pinned, created_at"),
                @Index(name = "idx_notice_category", columnList = "category")
        }
)
@Getter
@Setter
public class SystemNotice {

    @Id
    @Column(name = "id", nullable = false, updatable = false, length = 36, columnDefinition = "CHAR(36)")
    private String id;

    @Enumerated(EnumType.STRING)
    @Column(name = "category", nullable = false, length = 20)
    private NoticeCategory category;

    @Column(name = "title", nullable = false, length = 200)
    private String title;

    @Column(name = "content", nullable = false, columnDefinition = "TEXT")
    private String content;

    @Column(name = "pinned", nullable = false)
    private boolean pinned = false;

    @Column(name = "published", nullable = false)
    private boolean published = true;

    @Column(name = "author_email", nullable = false, length = 100)
    private String authorEmail;

    @Column(name = "created_at", nullable = false, updatable = false, columnDefinition = "DATETIME")
    private LocalDateTime createdAt;

    @Column(name = "updated_at", nullable = false, columnDefinition = "DATETIME")
    private LocalDateTime updatedAt;

    @PrePersist
    protected void onCreate() {
        if (this.id == null || this.id.isBlank()) {
            this.id = SecureIdGenerator.newNoticeId();
        }
        if (this.category == null) {
            this.category = NoticeCategory.NOTICE;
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
