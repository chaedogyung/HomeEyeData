package com.homeeyedata.repository;

import com.homeeyedata.entity.AdminAuditLog;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface AdminAuditLogRepository extends JpaRepository<AdminAuditLog, String> {
    List<AdminAuditLog> findTop200ByOrderByCreatedAtDesc();
}
