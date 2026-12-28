-- ============================================================================
-- HomeEye DB 표준 스키마 (암호학적 난수 기반 불투명 CHAR(36) PK/FK 적용)
-- 대상 DB: MySQL 8+ / 9+ (homeeye)
-- - 순차 증가 숫자(AUTO_INCREMENT 1, 2, 3...) 완전 제거
-- - 모든 PK/FK ID는 128비트 SecureRandom 기반 36자리 불투명 식별자(CHAR(36)) 사용
--   * users.id              : usr_<32-hex>
--   * user_device.id        : dev_<32-hex>
--   * device_access_log.id  : log_<32-hex>
--   * user_refresh_token.id : rtk_<32-hex>
-- ============================================================================

USE homeeye;

-- ----------------------------------------------------------------------------
-- 1. users : 사용자 계정 테이블
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    id CHAR(36) COLLATE utf8mb4_unicode_ci NOT NULL,
    nickname VARCHAR(50) COLLATE utf8mb4_unicode_ci NOT NULL,
    email VARCHAR(100) COLLATE utf8mb4_unicode_ci NOT NULL,
    password VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL,
    role VARCHAR(20) COLLATE utf8mb4_unicode_ci NOT NULL,
    provider VARCHAR(20) COLLATE utf8mb4_unicode_ci NULL,
    provider_id VARCHAR(128) COLLATE utf8mb4_unicode_ci NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uk_users_email (email),
    KEY idx_users_provider_id (provider, provider_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 2. user_device : 계정별 등록 카메라/뷰어 기기 테이블
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS user_device (
    id CHAR(36) COLLATE utf8mb4_unicode_ci NOT NULL,
    user_id CHAR(36) COLLATE utf8mb4_unicode_ci NOT NULL,
    device_id VARCHAR(128) COLLATE utf8mb4_unicode_ci NOT NULL,
    device_name VARCHAR(100) COLLATE utf8mb4_unicode_ci NOT NULL,
    device_role VARCHAR(20) COLLATE utf8mb4_unicode_ci NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uk_user_device_device_id (device_id),
    KEY idx_user_device_user_role (user_id, device_role),
    CONSTRAINT fk_user_device_user
        FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 3. device_access_log : CCTV 송출·뷰어 접속/중계 전환 보안 감사 이력
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS device_access_log (
    id CHAR(36) COLLATE utf8mb4_unicode_ci NOT NULL,
    user_id CHAR(36) COLLATE utf8mb4_unicode_ci NOT NULL,
    user_device_id CHAR(36) COLLATE utf8mb4_unicode_ci NULL,
    device_id VARCHAR(128) COLLATE utf8mb4_unicode_ci NOT NULL,
    device_name_snapshot VARCHAR(100) COLLATE utf8mb4_unicode_ci NOT NULL,
    event_type VARCHAR(30) COLLATE utf8mb4_unicode_ci NOT NULL,
    connection_mode VARCHAR(30) COLLATE utf8mb4_unicode_ci NOT NULL,
    client_ip VARCHAR(64) COLLATE utf8mb4_unicode_ci NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_access_log_user_created (user_id, created_at),
    KEY idx_access_log_device (user_device_id),
    CONSTRAINT fk_access_log_user
        FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT fk_access_log_device
        FOREIGN KEY (user_device_id) REFERENCES user_device (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 4. user_refresh_token : 기기별 리프레시 토큰 및 원격 로그아웃 무효화 관리
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS user_refresh_token (
    id CHAR(36) COLLATE utf8mb4_unicode_ci NOT NULL,
    user_id CHAR(36) COLLATE utf8mb4_unicode_ci NOT NULL,
    device_id VARCHAR(128) COLLATE utf8mb4_unicode_ci NOT NULL,
    token_hash VARCHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL,
    access_jti VARCHAR(36) COLLATE utf8mb4_unicode_ci NOT NULL,
    client_ip VARCHAR(64) COLLATE utf8mb4_unicode_ci NULL,
    expires_at DATETIME NOT NULL,
    revoked TINYINT(1) NOT NULL DEFAULT 0,
    revoked_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uk_refresh_token_hash (token_hash),
    KEY idx_refresh_token_user_revoked (user_id, revoked),
    KEY idx_refresh_token_access_jti (access_jti),
    KEY idx_refresh_token_user_device (user_id, device_id),
    CONSTRAINT fk_refresh_token_user
        FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 5. support_ticket : 고객 문제제기·사용법 문의·불만·요구사항·민원제기 통합 테이블
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS support_ticket (
    id CHAR(36) COLLATE utf8mb4_unicode_ci NOT NULL,
    user_id CHAR(36) COLLATE utf8mb4_unicode_ci NULL,
    reporter_email VARCHAR(100) COLLATE utf8mb4_unicode_ci NOT NULL,
    reporter_nickname VARCHAR(50) COLLATE utf8mb4_unicode_ci NULL,
    category VARCHAR(20) COLLATE utf8mb4_unicode_ci NOT NULL,
    priority VARCHAR(20) COLLATE utf8mb4_unicode_ci NOT NULL,
    status VARCHAR(20) COLLATE utf8mb4_unicode_ci NOT NULL,
    title VARCHAR(200) COLLATE utf8mb4_unicode_ci NOT NULL,
    content TEXT COLLATE utf8mb4_unicode_ci NOT NULL,
    device_info VARCHAR(200) COLLATE utf8mb4_unicode_ci NULL,
    client_ip VARCHAR(64) COLLATE utf8mb4_unicode_ci NULL,
    admin_reply TEXT COLLATE utf8mb4_unicode_ci NULL,
    internal_memo TEXT COLLATE utf8mb4_unicode_ci NULL,
    assigned_admin_email VARCHAR(100) COLLATE utf8mb4_unicode_ci NULL,
    replied_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_ticket_status_created (status, created_at),
    KEY idx_ticket_category (category),
    KEY idx_ticket_user (user_id),
    CONSTRAINT fk_ticket_user
        FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 6. system_notice : 공지사항·사용법 가이드·FAQ·보안 공지 테이블
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS system_notice (
    id CHAR(36) COLLATE utf8mb4_unicode_ci NOT NULL,
    category VARCHAR(20) COLLATE utf8mb4_unicode_ci NOT NULL,
    title VARCHAR(200) COLLATE utf8mb4_unicode_ci NOT NULL,
    content TEXT COLLATE utf8mb4_unicode_ci NOT NULL,
    pinned TINYINT(1) NOT NULL DEFAULT 0,
    published TINYINT(1) NOT NULL DEFAULT 1,
    author_email VARCHAR(100) COLLATE utf8mb4_unicode_ci NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_notice_published_pinned (published, pinned, created_at),
    KEY idx_notice_category (category)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------------------
-- 7. admin_audit_log : 관리자 행위 보안 감사 로그 테이블
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS admin_audit_log (
    id CHAR(36) COLLATE utf8mb4_unicode_ci NOT NULL,
    admin_email VARCHAR(100) COLLATE utf8mb4_unicode_ci NOT NULL,
    action_type VARCHAR(40) COLLATE utf8mb4_unicode_ci NOT NULL,
    target_type VARCHAR(40) COLLATE utf8mb4_unicode_ci NOT NULL,
    target_id VARCHAR(128) COLLATE utf8mb4_unicode_ci NULL,
    summary VARCHAR(300) COLLATE utf8mb4_unicode_ci NOT NULL,
    client_ip VARCHAR(64) COLLATE utf8mb4_unicode_ci NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_admin_audit_created (created_at),
    KEY idx_admin_audit_admin (admin_email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
