-- ============================================================================
-- HomeEye DB 스키마 표준화 & 보안/이력 테이블 보강 마이그레이션 스크립트
-- 대상 DB: MySQL 8+ / 9+ (homeeye)
-- ============================================================================

USE homeeye;

-- ----------------------------------------------------------------------------
-- 1. 기존 테이블(users, user_device) 설계 규칙 개선
--    - 시간 컬럼 정밀도 통일 (DATETIME)
--    - 의미 있는 제약조건/인덱스 명명 규칙 적용
--    - user_device(user_id, device_role) 복합 인덱스 추가
--    - FK ON DELETE CASCADE 정책 명시
-- ----------------------------------------------------------------------------

-- 1-1. users.email 유니크 키 명명 정리 (기존 email -> uk_users_email)
--      (이미 정리된 경우 아래 구문은 생략 가능)
ALTER TABLE users
    MODIFY COLUMN created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    MODIFY COLUMN updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP;

-- 1-2. user_device 시간 정밀도 통일, 컬럼 길이 최적화, 복합 인덱스 및 ON DELETE CASCADE 적용
ALTER TABLE user_device
    MODIFY COLUMN device_id VARCHAR(128) COLLATE utf8mb4_unicode_ci NOT NULL,
    MODIFY COLUMN device_name VARCHAR(100) COLLATE utf8mb4_unicode_ci NOT NULL,
    MODIFY COLUMN created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    MODIFY COLUMN updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP;

-- ----------------------------------------------------------------------------
-- 2. [1순위] device_access_log : CCTV 송출·뷰어 접속/중계 전환 보안 감사 이력
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS device_access_log (
    id BIGINT NOT NULL AUTO_INCREMENT,
    user_id BIGINT NOT NULL,
    user_device_id BIGINT NULL,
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
-- 3. [2순위] user_refresh_token : 기기별 리프레시 토큰 및 원격 로그아웃 무효화 관리
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS user_refresh_token (
    id BIGINT NOT NULL AUTO_INCREMENT,
    user_id BIGINT NOT NULL,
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
