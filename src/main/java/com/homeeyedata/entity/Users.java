package com.homeeyedata.entity;

import com.homeeyedata.constant.Role;
import com.homeeyedata.dto.UserFormDto;
import com.homeeyedata.security.SecureIdGenerator;
import com.homeeyedata.security.XssDecode;
import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;
import lombok.ToString;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;

/**
 * HomeEye 사용자 계정 테이블({@code users}) 엔티티입니다.
 * - 이메일 유니크 제약({@code uk_users_email})을 명시하고 시간 컬럼을 {@code DATETIME} 으로 통일했습니다.
 * - 회원 생성 시 닉네임·이메일에 {@link XssDecode#cleanXss(String)} 를 적용하여 Stored XSS 를 차단합니다.
 */
@Entity
@Table(
        name = "users",
        uniqueConstraints = {
                @UniqueConstraint(name = "uk_users_email", columnNames = "email")
        },
        indexes = {
                @Index(name = "idx_users_provider_id", columnList = "provider, provider_id")
        }
)
@Getter
@Setter
@ToString
public class Users {

    @Id
    @Column(name = "id", nullable = false, updatable = false, length = 36, columnDefinition = "CHAR(36)")
    private String id;

    @Column(nullable = false, length = 50)
    private String nickname;

    @Column(nullable = false, length = 100)
    private String email;

    @Column(nullable = false, length = 255)
    private String password;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private Role role;

    @Column(name = "provider", length = 20)
    private String provider;

    @Column(name = "provider_id", length = 128)
    private String providerId;

    @Column(name = "created_at", nullable = false, updatable = false, columnDefinition = "DATETIME")
    private LocalDateTime createdAt; // 가입 일시

    @Column(name = "updated_at", nullable = false, columnDefinition = "DATETIME")
    private LocalDateTime updatedAt; // 정보 수정 일시

    // Hibernate 어노테이션 대신 순수 JPA 스펙을 사용하여 시간 자동 기록
    @PrePersist
    protected void onCreate() {
        if (this.id == null || this.id.isBlank()) {
            this.id = SecureIdGenerator.newUserId();
        }
        LocalDateTime now = LocalDateTime.now().truncatedTo(ChronoUnit.SECONDS);
        this.createdAt = now;
        this.updatedAt = now;
    }

    @PreUpdate
    protected void onUpdate() {
        this.updatedAt = LocalDateTime.now().truncatedTo(ChronoUnit.SECONDS);
    }

    public static Users createUser(UserFormDto userFormDto, PasswordEncoder passwordEncoder){
        Users users = new Users();

        users.setNickname(XssDecode.cleanXss(userFormDto.getNickname()));
        users.setEmail(XssDecode.cleanXss(userFormDto.getEmail()));
        String password = passwordEncoder.encode(userFormDto.getPassword());
        users.setPassword(password);
        users.setRole(Role.USER);
        users.setProvider("LOCAL");

        return users;
    }

    public static Users createGoogleUser(String providerId,
                                         String email,
                                         String nickname,
                                         String encodedRandomPassword) {
        Users users = new Users();
        users.setNickname(XssDecode.cleanXss(nickname));
        users.setEmail(XssDecode.cleanXss(email));
        users.setPassword(encodedRandomPassword);
        users.setRole(Role.USER);
        users.setProvider("GOOGLE");
        users.setProviderId(providerId);
        return users;
    }
}