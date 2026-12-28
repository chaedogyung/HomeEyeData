package com.homeeyedata.service;

import com.homeeyedata.constant.Role;
import com.homeeyedata.constant.TicketCategory;
import com.homeeyedata.constant.TicketPriority;
import com.homeeyedata.constant.TicketStatus;
import com.homeeyedata.entity.SupportTicket;
import com.homeeyedata.entity.Users;
import com.homeeyedata.repository.*;
import com.homeeyedata.security.SecureIdGenerator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AdminDataServiceTest {

    @Mock private UsersRepository usersRepository;
    @Mock private UserDeviceRepository userDeviceRepository;
    @Mock private DeviceAccessLogRepository deviceAccessLogRepository;
    @Mock private UserRefreshTokenRepository userRefreshTokenRepository;
    @Mock private SupportTicketRepository supportTicketRepository;
    @Mock private SystemNoticeRepository systemNoticeRepository;
    @Mock private AdminAuditLogRepository adminAuditLogRepository;

    private AdminDataService adminDataService;

    @BeforeEach
    void setUp() {
        adminDataService = new AdminDataService(
                usersRepository,
                userDeviceRepository,
                deviceAccessLogRepository,
                userRefreshTokenRepository,
                supportTicketRepository,
                systemNoticeRepository,
                adminAuditLogRepository
        );
    }

    @Test
    @DisplayName("신규 CSPRNG 불투명 ID(tkt_/ntc_/aud_) 36자리 형식 및 고유성 검증")
    void opaqueAdminIdsFormat() {
        String tkt = SecureIdGenerator.newTicketId();
        String ntc = SecureIdGenerator.newNoticeId();
        String aud = SecureIdGenerator.newAdminAuditId();

        assertTrue(tkt.matches("^tkt_[0-9a-f]{32}$"));
        assertTrue(ntc.matches("^ntc_[0-9a-f]{32}$"));
        assertTrue(aud.matches("^aud_[0-9a-f]{32}$"));
        assertNotEquals(tkt, SecureIdGenerator.newTicketId());
    }

    @Test
    @DisplayName("관리자 본인 계정 강등 시 IllegalStateException 차단")
    void preventSelfDemotion() {
        Users admin = new Users();
        admin.setId(SecureIdGenerator.newUserId());
        admin.setEmail("admin@homeeye.com");
        admin.setRole(Role.ADMIN);

        when(usersRepository.findById(admin.getId())).thenReturn(Optional.of(admin));

        assertThrows(IllegalStateException.class, () ->
                adminDataService.updateUserRole(admin.getId(), "USER", "admin@homeeye.com", "127.0.0.1"));
        verify(usersRepository, never()).save(any());
    }

    @Test
    @DisplayName("고객 민원 접수 시 XSS 스크립트 제거 및 답변 시 상태 자동 RESOLVED 전환")
    void ticketCreateSanitizesXssAndReplyUpdatesStatus() {
        when(usersRepository.findByEmail("user@test.com")).thenReturn(null);
        when(supportTicketRepository.save(any(SupportTicket.class))).thenAnswer(inv -> {
            SupportTicket t = inv.getArgument(0);
            if (t.getId() == null) t.setId(SecureIdGenerator.newTicketId());
            return t;
        });

        Map<String, Object> created = adminDataService.createTicket(
                "user@test.com", "고객1", "COMPLAINT", "URGENT",
                "<script>alert(1)</script>영상이 끊깁니다",
                "LTE 환경에서 <img src=x onerror=alert(1)> 끊김 발생",
                "Galaxy S24", "1.2.3.4", "admin@homeeye.com"
        );

        assertEquals("영상이 끊깁니다", created.get("title"));
        assertEquals("COMPLAINT", created.get("category"));
        assertEquals("URGENT", created.get("priority"));
        assertFalse(String.valueOf(created.get("content")).contains("onerror"));

        SupportTicket stored = new SupportTicket();
        stored.setId((String) created.get("id"));
        stored.setReporterEmail("user@test.com");
        stored.setCategory(TicketCategory.COMPLAINT);
        stored.setPriority(TicketPriority.URGENT);
        stored.setStatus(TicketStatus.OPEN);
        stored.setTitle("영상이 끊깁니다");
        stored.setContent("끊김 발생");

        when(supportTicketRepository.findById(stored.getId())).thenReturn(Optional.of(stored));

        Map<String, Object> replied = adminDataService.replyAndUpdateTicket(
                stored.getId(), null, "HIGH", "TURN 설정을 개선했습니다.", "내부 확인 완료",
                "admin@homeeye.com", "127.0.0.1"
        );

        assertEquals("RESOLVED", replied.get("status"));
        assertEquals("HIGH", replied.get("priority"));
        assertEquals("TURN 설정을 개선했습니다.", replied.get("adminReply"));
        verify(adminAuditLogRepository, times(2)).save(any());
    }

    @Test
    @DisplayName("백엔드 엄격 유효성 검증: 잘못된 이메일·길이 초과·빈 답변 RESOLVED·잘못된 Enum 400 차단")
    void strictValidationRejectsInvalidInputs() {
        // 잘못된 이메일 형식
        assertThrows(IllegalArgumentException.class, () -> adminDataService.createTicket(
                "not-an-email", "고객", "BUG", "NORMAL", "제목입니다", "상세 내용입니다.", null, "1.1.1.1", "admin"));

        // 제목 200자 초과
        assertThrows(IllegalArgumentException.class, () -> adminDataService.createTicket(
                "user@test.com", "고객", "BUG", "NORMAL", "가".repeat(201), "상세 내용입니다.", null, "1.1.1.1", "admin"));

        // 허용되지 않은 카테고리 Enum
        assertThrows(IllegalArgumentException.class, () -> adminDataService.createTicket(
                "user@test.com", "고객", "HACK_CATEGORY", "NORMAL", "제목입니다", "상세 내용입니다.", null, "1.1.1.1", "admin"));

        // 답변 없이 RESOLVED 전환 차단
        SupportTicket stored = new SupportTicket();
        stored.setId(SecureIdGenerator.newTicketId());
        stored.setStatus(TicketStatus.OPEN);
        stored.setPriority(TicketPriority.NORMAL);
        when(supportTicketRepository.findById(stored.getId())).thenReturn(Optional.of(stored));

        assertThrows(IllegalArgumentException.class, () -> adminDataService.replyAndUpdateTicket(
                stored.getId(), "RESOLVED", null, "   ", null, "admin", "1.1.1.1"));

        // 공지 제목/내용 최소 길이 미달 차단
        assertThrows(IllegalArgumentException.class, () -> adminDataService.createNotice(
                "NOTICE", "가", "짧음", false, true, "admin", "1.1.1.1"));
    }
}
