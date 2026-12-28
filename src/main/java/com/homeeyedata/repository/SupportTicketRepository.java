package com.homeeyedata.repository;

import com.homeeyedata.constant.TicketPriority;
import com.homeeyedata.constant.TicketStatus;
import com.homeeyedata.entity.SupportTicket;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface SupportTicketRepository extends JpaRepository<SupportTicket, String> {
    List<SupportTicket> findAllByOrderByCreatedAtDesc();
    List<SupportTicket> findTop5ByOrderByCreatedAtDesc();
    List<SupportTicket> findByReporterEmailOrderByCreatedAtDesc(String reporterEmail);
    long countByStatusIn(List<TicketStatus> statuses);
    long countByPriorityAndStatusIn(TicketPriority priority, List<TicketStatus> statuses);
}
