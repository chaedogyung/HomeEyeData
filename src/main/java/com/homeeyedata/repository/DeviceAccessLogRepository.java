package com.homeeyedata.repository;

import com.homeeyedata.entity.DeviceAccessLog;
import com.homeeyedata.entity.Users;
import org.springframework.data.jpa.repository.JpaRepository;

import java.time.LocalDateTime;
import java.util.List;

/**
 * CCTV 송출·접속 보안 감사 이력({@code device_access_log}) 조회 및 저장 리포지토리입니다.
 */
public interface DeviceAccessLogRepository extends JpaRepository<DeviceAccessLog, String> {
    /**
     * 특정 사용자의 최근 CCTV 송출·접속 이력 최대 30건을 최신순으로 조회합니다.
     * {@code idx_access_log_user_created(user_id, created_at)} 복합 인덱스를 활용합니다.
     */
    List<DeviceAccessLog> findTop30ByUsersOrderByCreatedAtDesc(Users users);

    List<DeviceAccessLog> findTop200ByOrderByCreatedAtDesc();

    List<DeviceAccessLog> findTop10ByOrderByCreatedAtDesc();

    long countByCreatedAtAfter(LocalDateTime since);
}
