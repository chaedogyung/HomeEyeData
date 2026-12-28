# HomeEye DB 스키마 변경 및 타 PC 적용 가이드

다른 컴퓨터에서 `HomeEye`, `HomeEyeData`, `HomeEyeAdmin`을 실행할 때 추가/변경된 DB 테이블과 관리자 계정을 동일하게 적용하는 방법입니다.

---

## 1. 추가된 테이블 목록 (총 3개 신규 테이블)
모든 신규 테이블은 기존 표준과 동일하게 **128비트 CSPRNG 불투명 ID (`CHAR(36)`)** PK를 사용합니다.

| 테이블명 | PK 접두사 | 용도 |
| :--- | :---: | :--- |
| `support_ticket` | `tkt_<32-hex>` | 고객 문제제기(`BUG`), 사용법(`USAGE`), 불만(`COMPLAINT`), 요구사항(`FEATURE`), 민원(`CIVIL`), 보안신고(`SECURITY`) 및 관리자 답변·내부 메모 |
| `system_notice` | `ntc_<32-hex>` | 공지사항(`NOTICE`), 사용법 가이드(`GUIDE`), `FAQ`, 점검(`MAINTENANCE`), 보안 공지(`SECURITY`) |
| `admin_audit_log` | `aud_<32-hex>` | 관리자 로그인·권한 변경·강제 로그아웃·기기 삭제·민원 처리·공지 변경·5회 로그인 잠금 감사 이력 |

---

## 2. 다른 컴퓨터에 DB 스키마 적용하는 방법

### 방법 A. SQL 스크립트 직접 실행 (권장 — 운영/신규 PC 모두 안전)
`schema-migration.sql`은 모든 테이블에 `CREATE TABLE IF NOT EXISTS`가 적용되어 있어 기존 데이터를 유지한 채 신규 테이블만 안전하게 추가합니다.

```bash
mysql -u livewire0320 -p homeeye < src/main/resources/db/schema-migration.sql
```

*(기존 `BIGINT AUTO_INCREMENT` 구버전 DB에서 처음 전환하는 경우에만 `migrate-opaque-ids.sql`을 먼저 실행하세요.)*

### 방법 B. Spring Boot 자동 반영
`HomeEyeData`의 `application.properties`에 `spring.jpa.hibernate.ddl-auto=update`가 설정되어 있으므로, `HomeEyeData`를 실행하면 신규 3개 테이블과 인덱스가 자동으로 생성됩니다.

---

## 3. 초기 관리자(ADMIN) 계정 설정 (타 PC용)

보안상 비밀번호 파일(`application-local.properties`)은 Git에 커밋되지 않습니다. 다른 PC에서 아래 두 가지 중 하나를 선택해 관리자 계정을 활성화하세요.

### 방법 1. 로컬 시크릿 파일 생성 (자동 시딩)
`HomeEyeData/src/main/resources/application-local.properties` 파일을 만들고 아래 내용을 입력한 뒤 `HomeEyeData`를 실행합니다.

```properties
homeeye.admin.init.id=<관리자_아이디>
homeeye.admin.init.password=<관리자_비밀번호>
homeeye.admin.init.nickname=시스템 관리자
```

### 방법 2. 기존 회원 계정에 ADMIN 권한 직접 부여
```sql
UPDATE users SET role = 'ADMIN' WHERE email = '<관리자_아이디_또는_이메일>';
```
