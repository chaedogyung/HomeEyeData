-- ============================================================================
-- 기존 BIGINT AUTO_INCREMENT PK/FK -> 암호학적 난수 CHAR(36) 무손실 마이그레이션
-- 대상 DB: MySQL 8+ (homeeye)
-- 주의: 기존 운영 데이터가 있는 DB에서 1회 실행합니다.
-- ============================================================================

USE homeeye;

SET FOREIGN_KEY_CHECKS = 0;

-- 1. 기존 외래키 제거
ALTER TABLE user_device DROP FOREIGN KEY fk_user_device_user;
ALTER TABLE device_access_log DROP FOREIGN KEY fk_access_log_user;
ALTER TABLE device_access_log DROP FOREIGN KEY fk_access_log_device;
ALTER TABLE user_refresh_token DROP FOREIGN KEY fk_refresh_token_user;

-- 2. 기존 숫자 ID -> 128비트 CSPRNG 불투명 CHAR(36) ID 매핑 테이블 생성
DROP TEMPORARY TABLE IF EXISTS tmp_user_id_map;
CREATE TEMPORARY TABLE tmp_user_id_map (
    old_id VARCHAR(36) COLLATE utf8mb4_unicode_ci NOT NULL PRIMARY KEY,
    new_id CHAR(36) COLLATE utf8mb4_unicode_ci NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO tmp_user_id_map (old_id, new_id)
SELECT CAST(id AS CHAR(36)), CONCAT('usr_', LOWER(HEX(RANDOM_BYTES(16))))
FROM users;

DROP TEMPORARY TABLE IF EXISTS tmp_device_id_map;
CREATE TEMPORARY TABLE tmp_device_id_map (
    old_id VARCHAR(36) COLLATE utf8mb4_unicode_ci NOT NULL PRIMARY KEY,
    new_id CHAR(36) COLLATE utf8mb4_unicode_ci NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO tmp_device_id_map (old_id, new_id)
SELECT CAST(id AS CHAR(36)), CONCAT('dev_', LOWER(HEX(RANDOM_BYTES(16))))
FROM user_device;

-- 3. 모든 테이블의 PK/FK 컬럼 타입을 BIGINT AUTO_INCREMENT -> CHAR(36) 으로 변환
ALTER TABLE users
    MODIFY COLUMN id CHAR(36) COLLATE utf8mb4_unicode_ci NOT NULL,
    MODIFY COLUMN role VARCHAR(20) COLLATE utf8mb4_unicode_ci NOT NULL;

ALTER TABLE user_device
    MODIFY COLUMN id CHAR(36) COLLATE utf8mb4_unicode_ci NOT NULL,
    MODIFY COLUMN user_id CHAR(36) COLLATE utf8mb4_unicode_ci NOT NULL;

ALTER TABLE device_access_log
    MODIFY COLUMN id CHAR(36) COLLATE utf8mb4_unicode_ci NOT NULL,
    MODIFY COLUMN user_id CHAR(36) COLLATE utf8mb4_unicode_ci NOT NULL,
    MODIFY COLUMN user_device_id CHAR(36) COLLATE utf8mb4_unicode_ci NULL;

ALTER TABLE user_refresh_token
    MODIFY COLUMN id CHAR(36) COLLATE utf8mb4_unicode_ci NOT NULL,
    MODIFY COLUMN user_id CHAR(36) COLLATE utf8mb4_unicode_ci NOT NULL;

-- 4. 기존 레코드의 모든 숫자 ID를 암호학적 난수 CHAR(36) ID로 무손실 치환
UPDATE users u
JOIN tmp_user_id_map m ON u.id = m.old_id
SET u.id = m.new_id;

UPDATE user_device d
JOIN tmp_device_id_map dm ON d.id = dm.old_id
JOIN tmp_user_id_map um ON d.user_id = um.old_id
SET d.id = dm.new_id,
    d.user_id = um.new_id;

UPDATE device_access_log l
JOIN tmp_user_id_map um ON l.user_id = um.old_id
LEFT JOIN tmp_device_id_map dm ON l.user_device_id = dm.old_id
SET l.id = CONCAT('log_', LOWER(HEX(RANDOM_BYTES(16)))),
    l.user_id = um.new_id,
    l.user_device_id = dm.new_id;

UPDATE user_refresh_token t
JOIN tmp_user_id_map um ON t.user_id = um.old_id
SET t.id = CONCAT('rtk_', LOWER(HEX(RANDOM_BYTES(16)))),
    t.user_id = um.new_id;

-- 5. 외래키 제약조건 복원
ALTER TABLE user_device
    ADD CONSTRAINT fk_user_device_user
        FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE;

ALTER TABLE device_access_log
    ADD CONSTRAINT fk_access_log_user
        FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    ADD CONSTRAINT fk_access_log_device
        FOREIGN KEY (user_device_id) REFERENCES user_device (id) ON DELETE SET NULL;

ALTER TABLE user_refresh_token
    ADD CONSTRAINT fk_refresh_token_user
        FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE;

DROP TEMPORARY TABLE IF EXISTS tmp_device_id_map;
DROP TEMPORARY TABLE IF EXISTS tmp_user_id_map;

SET FOREIGN_KEY_CHECKS = 1;
