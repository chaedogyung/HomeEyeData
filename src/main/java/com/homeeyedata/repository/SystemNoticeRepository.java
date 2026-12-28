package com.homeeyedata.repository;

import com.homeeyedata.entity.SystemNotice;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface SystemNoticeRepository extends JpaRepository<SystemNotice, String> {
    List<SystemNotice> findAllByOrderByPinnedDescCreatedAtDesc();
    List<SystemNotice> findByPublishedTrueOrderByPinnedDescCreatedAtDesc();
    long countByPublishedTrue();
}
