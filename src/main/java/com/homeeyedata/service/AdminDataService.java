package com.homeeyedata.service;

import com.homeeyedata.constant.*;
import com.homeeyedata.entity.*;
import com.homeeyedata.repository.*;
import com.homeeyedata.security.XssDecode;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.*;

/**
 * HomeEyeAdmin 관리자 콘솔 전용 통합 데이터 조회·운영·감사 서비스입니다.
 * - 회원·기기·접속 로그·활성 세션·고객 민원/문의·공지/FAQ·관리자 감사 로그 전체를 관리합니다.
 * - 모든 변경 작업은 {@code admin_audit_log} 테이블에 자동 기록됩니다.
 */
@Service
@Transactional
@RequiredArgsConstructor
public class AdminDataService {

    private final UsersRepository usersRepository;
    private final UserDeviceRepository userDeviceRepository;
    private final DeviceAccessLogRepository deviceAccessLogRepository;
    private final UserRefreshTokenRepository userRefreshTokenRepository;
    private final SupportTicketRepository supportTicketRepository;
    private final SystemNoticeRepository systemNoticeRepository;
    private final AdminAuditLogRepository adminAuditLogRepository;

    private static final List<TicketStatus> UNRESOLVED_STATUSES = List.of(TicketStatus.OPEN, TicketStatus.IN_PROGRESS);
    private static final java.util.regex.Pattern EMAIL_PATTERN =
            java.util.regex.Pattern.compile("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$");
    private static final int MAX_EMAIL_LEN = 100;
    private static final int MAX_NICKNAME_LEN = 50;
    private static final int MAX_TITLE_LEN = 200;
    private static final int MAX_DEVICE_INFO_LEN = 200;
    private static final int MAX_TICKET_CONTENT_LEN = 5000;
    private static final int MAX_INTERNAL_MEMO_LEN = 3000;
    private static final int MAX_NOTICE_CONTENT_LEN = 10000;

    @Transactional(readOnly = true)
    public Map<String, Object> getDashboardSummary() {
        LocalDateTime now = LocalDateTime.now().truncatedTo(ChronoUnit.SECONDS);
        LocalDateTime since24h = now.minusHours(24);

        Map<String, Object> stats = new LinkedHashMap<>();
        stats.put("totalUsers", usersRepository.count());
        stats.put("adminUsers", usersRepository.countByRole(Role.ADMIN));
        stats.put("googleUsers", usersRepository.countByProviderIgnoreCase("GOOGLE"));
        stats.put("totalDevices", userDeviceRepository.count());
        stats.put("cameraDevices", userDeviceRepository.countByDeviceRole(DeviceRole.CAMERA));
        stats.put("viewerDevices", userDeviceRepository.countByDeviceRole(DeviceRole.MONITOR));
        stats.put("activeSessions", userRefreshTokenRepository.countByRevokedFalseAndExpiresAtAfter(now));
        stats.put("totalSessions", userRefreshTokenRepository.count());
        stats.put("logsLast24h", deviceAccessLogRepository.countByCreatedAtAfter(since24h));
        stats.put("totalLogs", deviceAccessLogRepository.count());
        stats.put("openTickets", supportTicketRepository.countByStatusIn(UNRESOLVED_STATUSES));
        stats.put("urgentTickets", supportTicketRepository.countByPriorityAndStatusIn(TicketPriority.URGENT, UNRESOLVED_STATUSES));
        stats.put("totalTickets", supportTicketRepository.count());
        stats.put("publishedNotices", systemNoticeRepository.countByPublishedTrue());
        stats.put("totalNotices", systemNoticeRepository.count());
        stats.put("totalAuditLogs", adminAuditLogRepository.count());

        List<Map<String, Object>> recentTickets = supportTicketRepository.findTop5ByOrderByCreatedAtDesc()
                .stream().map(this::toTicketSummaryMap).toList();
        List<Map<String, Object>> recentLogs = deviceAccessLogRepository.findTop10ByOrderByCreatedAtDesc()
                .stream().map(this::toAccessLogMap).toList();

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("stats", stats);
        result.put("recentTickets", recentTickets);
        result.put("recentLogs", recentLogs);
        result.put("serverTime", now.toString());
        return result;
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listUsers(String keyword, String roleFilter, String providerFilter) {
        String kw = normalizeFilter(keyword);
        String rf = normalizeFilter(roleFilter);
        String pf = normalizeFilter(providerFilter);

        List<UserDevice> allDevices = userDeviceRepository.findAll();
        Map<String, Long> deviceCounts = new HashMap<>();
        for (UserDevice d : allDevices) {
            if (d.getUsers() != null) {
                deviceCounts.merge(d.getUsers().getId(), 1L, Long::sum);
            }
        }

        return usersRepository.findAllByOrderByCreatedAtDesc().stream()
                .filter(u -> {
                    if (!rf.isEmpty() && !rf.equals("all") && !u.getRole().name().equalsIgnoreCase(rf)) {
                        return false;
                    }
                    String prov = u.getProvider() == null || u.getProvider().isBlank() ? "LOCAL" : u.getProvider();
                    if (!pf.isEmpty() && !pf.equals("all") && !prov.equalsIgnoreCase(pf)) {
                        return false;
                    }
                    if (!kw.isEmpty()) {
                        String email = safeLower(u.getEmail());
                        String nick = safeLower(u.getNickname());
                        String id = safeLower(u.getId());
                        return email.contains(kw) || nick.contains(kw) || id.contains(kw);
                    }
                    return true;
                })
                .map(u -> toUserMap(u, deviceCounts.getOrDefault(u.getId(), 0L)))
                .toList();
    }

    @Transactional(readOnly = true)
    public Optional<Map<String, Object>> getUserDetail(String userId) {
        return usersRepository.findById(userId).map(user -> {
            List<Map<String, Object>> devices = userDeviceRepository.findByUsers(user)
                    .stream().map(this::toDeviceMap).toList();
            List<Map<String, Object>> logs = deviceAccessLogRepository.findTop30ByUsersOrderByCreatedAtDesc(user)
                    .stream().map(this::toAccessLogMap).toList();
            List<Map<String, Object>> sessions = userRefreshTokenRepository.findByUsersOrderByCreatedAtDesc(user)
                    .stream().map(this::toSessionMap).toList();
            List<Map<String, Object>> tickets = supportTicketRepository.findByReporterEmailOrderByCreatedAtDesc(user.getEmail())
                    .stream().map(this::toTicketSummaryMap).toList();

            Map<String, Object> detail = new LinkedHashMap<>();
            detail.put("user", toUserMap(user, devices.size()));
            detail.put("devices", devices);
            detail.put("logs", logs);
            detail.put("sessions", sessions);
            detail.put("tickets", tickets);
            return detail;
        });
    }

    public Map<String, Object> updateUserRole(String userId, String newRoleRaw, String adminEmail, String clientIp) {
        Users user = usersRepository.findById(userId)
                .orElseThrow(() -> new NoSuchElementException("해당 회원을 찾을 수 없습니다."));
        Role newRole;
        try {
            newRole = Role.valueOf(newRoleRaw.trim().toUpperCase(Locale.ROOT));
        } catch (Exception e) {
            throw new IllegalArgumentException("유효하지 않은 권한 값입니다. (USER 또는 ADMIN)");
        }
        if (user.getEmail().equalsIgnoreCase(adminEmail) && newRole != Role.ADMIN) {
            throw new IllegalStateException("현재 로그인 중인 본인 관리자 계정의 권한은 강등할 수 없습니다.");
        }
        Role oldRole = user.getRole();
        user.setRole(newRole);
        usersRepository.save(user);

        recordAudit(adminEmail, "USER_ROLE_CHANGE", "USER", user.getId(),
                user.getEmail() + " 권한 변경: " + oldRole + " -> " + newRole, clientIp);
        return toUserMap(user, userDeviceRepository.findByUsers(user).size());
    }

    public int forceLogoutUser(String userId, String adminEmail, String clientIp) {
        Users user = usersRepository.findById(userId)
                .orElseThrow(() -> new NoSuchElementException("해당 회원을 찾을 수 없습니다."));
        List<UserRefreshToken> active = userRefreshTokenRepository.findByUsersAndRevokedFalse(user);
        LocalDateTime now = LocalDateTime.now().truncatedTo(ChronoUnit.SECONDS);
        for (UserRefreshToken token : active) {
            token.setRevoked(true);
            token.setRevokedAt(now);
        }
        recordAudit(adminEmail, "USER_FORCE_LOGOUT", "USER", user.getId(),
                user.getEmail() + " 전체 기기 강제 로그아웃 (" + active.size() + "개 세션 무효화)", clientIp);
        return active.size();
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listDevices(String keyword, String roleFilter) {
        String kw = normalizeFilter(keyword);
        String rf = normalizeFilter(roleFilter);
        return userDeviceRepository.findAllByOrderByCreatedAtDesc().stream()
                .filter(d -> {
                    if (!rf.isEmpty() && !rf.equals("all") && !d.getDeviceRole().name().equalsIgnoreCase(rf)) {
                        return false;
                    }
                    if (!kw.isEmpty()) {
                        String ownerEmail = d.getUsers() != null ? safeLower(d.getUsers().getEmail()) : "";
                        return safeLower(d.getDeviceName()).contains(kw)
                                || safeLower(d.getDeviceId()).contains(kw)
                                || ownerEmail.contains(kw);
                    }
                    return true;
                })
                .map(this::toDeviceMap)
                .toList();
    }

    public void deleteDevice(String devicePk, String adminEmail, String clientIp) {
        UserDevice device = userDeviceRepository.findById(devicePk)
                .orElseThrow(() -> new NoSuchElementException("해당 기기를 찾을 수 없습니다."));
        Users owner = device.getUsers();
        String deviceName = device.getDeviceName();
        String deviceId = device.getDeviceId();

        if (owner != null) {
            List<UserRefreshToken> tokens = userRefreshTokenRepository
                    .findByUsersAndDeviceIdAndRevokedFalse(owner, deviceId);
            LocalDateTime now = LocalDateTime.now().truncatedTo(ChronoUnit.SECONDS);
            for (UserRefreshToken t : tokens) {
                t.setRevoked(true);
                t.setRevokedAt(now);
            }
        }
        userDeviceRepository.delete(device);

        recordAudit(adminEmail, "DEVICE_DELETE", "DEVICE", devicePk,
                "기기 강제 삭제: " + deviceName + " (" + (owner != null ? owner.getEmail() : "unknown") + ")", clientIp);
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listAccessLogs(String keyword, String eventTypeFilter) {
        String kw = normalizeFilter(keyword);
        String ef = normalizeFilter(eventTypeFilter);
        return deviceAccessLogRepository.findTop200ByOrderByCreatedAtDesc().stream()
                .filter(l -> {
                    if (!ef.isEmpty() && !ef.equals("all") && !l.getEventType().name().equalsIgnoreCase(ef)) {
                        return false;
                    }
                    if (!kw.isEmpty()) {
                        String ownerEmail = l.getUsers() != null ? safeLower(l.getUsers().getEmail()) : "";
                        return ownerEmail.contains(kw)
                                || safeLower(l.getDeviceNameSnapshot()).contains(kw)
                                || safeLower(l.getClientIp()).contains(kw)
                                || safeLower(l.getConnectionMode()).contains(kw);
                    }
                    return true;
                })
                .map(this::toAccessLogMap)
                .toList();
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listSessions(String keyword, boolean activeOnly) {
        String kw = normalizeFilter(keyword);
        LocalDateTime now = LocalDateTime.now();
        return userRefreshTokenRepository.findTop200ByOrderByCreatedAtDesc().stream()
                .filter(t -> {
                    boolean isActive = !t.isRevoked() && t.getExpiresAt().isAfter(now);
                    if (activeOnly && !isActive) {
                        return false;
                    }
                    if (!kw.isEmpty()) {
                        String ownerEmail = t.getUsers() != null ? safeLower(t.getUsers().getEmail()) : "";
                        return ownerEmail.contains(kw)
                                || safeLower(t.getDeviceId()).contains(kw)
                                || safeLower(t.getClientIp()).contains(kw);
                    }
                    return true;
                })
                .map(this::toSessionMap)
                .toList();
    }

    public void revokeSession(String sessionId, String adminEmail, String clientIp) {
        UserRefreshToken token = userRefreshTokenRepository.findById(sessionId)
                .orElseThrow(() -> new NoSuchElementException("해당 세션을 찾을 수 없습니다."));
        if (!token.isRevoked()) {
            token.setRevoked(true);
            token.setRevokedAt(LocalDateTime.now().truncatedTo(ChronoUnit.SECONDS));
            userRefreshTokenRepository.save(token);
        }
        String owner = token.getUsers() != null ? token.getUsers().getEmail() : "unknown";
        recordAudit(adminEmail, "SESSION_REVOKE", "SESSION", sessionId,
                "세션 강제 만료: " + owner + " / 기기=" + token.getDeviceId(), clientIp);
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listTickets(String keyword, String categoryFilter, String statusFilter, String priorityFilter) {
        String kw = normalizeFilter(keyword);
        String cf = normalizeFilter(categoryFilter);
        String sf = normalizeFilter(statusFilter);
        String pf = normalizeFilter(priorityFilter);

        return supportTicketRepository.findAllByOrderByCreatedAtDesc().stream()
                .filter(t -> {
                    if (!cf.isEmpty() && !cf.equals("all") && !t.getCategory().name().equalsIgnoreCase(cf)) return false;
                    if (!sf.isEmpty() && !sf.equals("all") && !t.getStatus().name().equalsIgnoreCase(sf)) return false;
                    if (!pf.isEmpty() && !pf.equals("all") && !t.getPriority().name().equalsIgnoreCase(pf)) return false;
                    if (!kw.isEmpty()) {
                        return safeLower(t.getTitle()).contains(kw)
                                || safeLower(t.getContent()).contains(kw)
                                || safeLower(t.getReporterEmail()).contains(kw)
                                || safeLower(t.getReporterNickname()).contains(kw);
                    }
                    return true;
                })
                .map(this::toTicketDetailMap)
                .toList();
    }

    @Transactional(readOnly = true)
    public Optional<Map<String, Object>> getTicket(String ticketId) {
        return supportTicketRepository.findById(ticketId).map(this::toTicketDetailMap);
    }

    public Map<String, Object> createTicket(String reporterEmail,
                                            String reporterNickname,
                                            String categoryRaw,
                                            String priorityRaw,
                                            String title,
                                            String content,
                                            String deviceInfo,
                                            String clientIp,
                                            String actorAdminEmail) {
        String cleanEmail = XssDecode.cleanXss(reporterEmail);
        String cleanTitle = XssDecode.cleanXss(title);
        String cleanContent = XssDecode.cleanXss(content);
        String cleanNick = XssDecode.cleanXss(reporterNickname);
        String cleanDeviceInfo = XssDecode.cleanXss(deviceInfo);

        if (cleanEmail == null || cleanEmail.isBlank()) {
            throw new IllegalArgumentException("신고자 이메일은 필수입니다.");
        }
        if (cleanEmail.length() > MAX_EMAIL_LEN || !EMAIL_PATTERN.matcher(cleanEmail).matches()) {
            throw new IllegalArgumentException("유효한 이메일 형식을 입력해 주세요. (최대 100자)");
        }
        if (cleanNick != null && cleanNick.length() > MAX_NICKNAME_LEN) {
            throw new IllegalArgumentException("닉네임은 최대 50자까지 입력할 수 있습니다.");
        }
        if (cleanTitle == null || cleanTitle.isBlank() || cleanTitle.length() < 2) {
            throw new IllegalArgumentException("제목은 최소 2자 이상 입력해 주세요.");
        }
        if (cleanTitle.length() > MAX_TITLE_LEN) {
            throw new IllegalArgumentException("제목은 최대 200자까지 입력할 수 있습니다.");
        }
        if (cleanContent == null || cleanContent.isBlank() || cleanContent.length() < 5) {
            throw new IllegalArgumentException("상세 내용은 최소 5자 이상 입력해 주세요.");
        }
        if (cleanContent.length() > MAX_TICKET_CONTENT_LEN) {
            throw new IllegalArgumentException("상세 내용은 최대 5,000자까지 입력할 수 있습니다.");
        }
        if (cleanDeviceInfo != null && cleanDeviceInfo.length() > MAX_DEVICE_INFO_LEN) {
            throw new IllegalArgumentException("기기/환경 정보는 최대 200자까지 입력할 수 있습니다.");
        }

        TicketCategory category = parseStrictEnum(TicketCategory.class, categoryRaw, TicketCategory.ETC, "유효하지 않은 민원 유형입니다.");
        TicketPriority priority = parseStrictEnum(TicketPriority.class, priorityRaw, TicketPriority.NORMAL, "유효하지 않은 우선순위입니다.");

        Users user = usersRepository.findByEmail(cleanEmail);
        SupportTicket ticket = new SupportTicket();
        ticket.setUsers(user);
        ticket.setReporterEmail(cleanEmail);
        ticket.setReporterNickname((cleanNick != null && !cleanNick.isBlank())
                ? cleanNick : (user != null ? user.getNickname() : "고객"));
        ticket.setCategory(category);
        ticket.setPriority(priority);
        ticket.setStatus(TicketStatus.OPEN);
        ticket.setTitle(cleanTitle);
        ticket.setContent(cleanContent);
        ticket.setDeviceInfo(cleanDeviceInfo);
        ticket.setClientIp(truncate(XssDecode.cleanXss(clientIp), 64));

        SupportTicket saved = supportTicketRepository.save(ticket);
        if (actorAdminEmail != null && !actorAdminEmail.isBlank()) {
            recordAudit(actorAdminEmail, "TICKET_CREATE", "TICKET", saved.getId(),
                    "고객 민원/문의 대리 접수: [" + saved.getCategory() + "] " + saved.getTitle(), clientIp);
        }
        return toTicketDetailMap(saved);
    }

    public Map<String, Object> replyAndUpdateTicket(String ticketId,
                                                    String statusRaw,
                                                    String priorityRaw,
                                                    String adminReply,
                                                    String internalMemo,
                                                    String adminEmail,
                                                    String clientIp) {
        SupportTicket ticket = supportTicketRepository.findById(ticketId)
                .orElseThrow(() -> new NoSuchElementException("해당 민원/문의를 찾을 수 없습니다."));

        TicketStatus nextStatus = ticket.getStatus();
        if (statusRaw != null && !statusRaw.isBlank()) {
            nextStatus = parseStrictEnum(TicketStatus.class, statusRaw, ticket.getStatus(), "유효하지 않은 처리 상태입니다.");
        }
        if (priorityRaw != null && !priorityRaw.isBlank()) {
            ticket.setPriority(parseStrictEnum(TicketPriority.class, priorityRaw, ticket.getPriority(), "유효하지 않은 우선순위입니다."));
        }
        String effectiveReply = ticket.getAdminReply();
        if (adminReply != null) {
            String cleanReply = XssDecode.cleanXss(adminReply);
            if (cleanReply.length() > MAX_TICKET_CONTENT_LEN) {
                throw new IllegalArgumentException("관리자 답변은 최대 5,000자까지 입력할 수 있습니다.");
            }
            ticket.setAdminReply(cleanReply);
            effectiveReply = cleanReply;
            if (!cleanReply.isBlank()) {
                ticket.setRepliedAt(LocalDateTime.now().truncatedTo(ChronoUnit.SECONDS));
                if (nextStatus == TicketStatus.OPEN && (statusRaw == null || statusRaw.isBlank())) {
                    nextStatus = TicketStatus.RESOLVED;
                }
            }
        }
        if (nextStatus == TicketStatus.RESOLVED && (effectiveReply == null || effectiveReply.isBlank())) {
            throw new IllegalArgumentException("'답변 완료(RESOLVED)' 상태로 변경하려면 고객 회신 답변을 입력해야 합니다.");
        }
        ticket.setStatus(nextStatus);

        if (internalMemo != null) {
            String cleanMemo = XssDecode.cleanXss(internalMemo);
            if (cleanMemo.length() > MAX_INTERNAL_MEMO_LEN) {
                throw new IllegalArgumentException("내부 메모는 최대 3,000자까지 입력할 수 있습니다.");
            }
            ticket.setInternalMemo(cleanMemo);
        }
        ticket.setAssignedAdminEmail(adminEmail);

        SupportTicket saved = supportTicketRepository.save(ticket);
        recordAudit(adminEmail, "TICKET_UPDATE", "TICKET", saved.getId(),
                "민원 처리 업데이트: [" + saved.getStatus() + "/" + saved.getPriority() + "] " + saved.getTitle(), clientIp);
        return toTicketDetailMap(saved);
    }

    public void deleteTicket(String ticketId, String adminEmail, String clientIp) {
        SupportTicket ticket = supportTicketRepository.findById(ticketId)
                .orElseThrow(() -> new NoSuchElementException("해당 민원/문의를 찾을 수 없습니다."));
        String title = ticket.getTitle();
        supportTicketRepository.delete(ticket);
        recordAudit(adminEmail, "TICKET_DELETE", "TICKET", ticketId, "민원 삭제: " + title, clientIp);
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listMyTickets(String email) {
        return supportTicketRepository.findByReporterEmailOrderByCreatedAtDesc(email)
                .stream().map(this::toPublicTicketMap).toList();
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listNotices(boolean publishedOnly) {
        List<SystemNotice> list = publishedOnly
                ? systemNoticeRepository.findByPublishedTrueOrderByPinnedDescCreatedAtDesc()
                : systemNoticeRepository.findAllByOrderByPinnedDescCreatedAtDesc();
        return list.stream().map(this::toNoticeMap).toList();
    }

    public Map<String, Object> createNotice(String categoryRaw, String title, String content,
                                            boolean pinned, boolean published, String adminEmail, String clientIp) {
        String cleanTitle = XssDecode.cleanXss(title);
        String cleanContent = XssDecode.cleanXss(content);
        validateNoticeFields(cleanTitle, cleanContent);

        SystemNotice notice = new SystemNotice();
        notice.setCategory(parseStrictEnum(NoticeCategory.class, categoryRaw, NoticeCategory.NOTICE, "유효하지 않은 공지 분류입니다."));
        notice.setTitle(cleanTitle);
        notice.setContent(cleanContent);
        notice.setPinned(pinned);
        notice.setPublished(published);
        notice.setAuthorEmail(adminEmail);
        SystemNotice saved = systemNoticeRepository.save(notice);

        recordAudit(adminEmail, "NOTICE_CREATE", "NOTICE", saved.getId(),
                "공지/FAQ 등록: [" + saved.getCategory() + "] " + saved.getTitle(), clientIp);
        return toNoticeMap(saved);
    }

    public Map<String, Object> updateNotice(String noticeId, String categoryRaw, String title, String content,
                                            Boolean pinned, Boolean published, String adminEmail, String clientIp) {
        SystemNotice notice = systemNoticeRepository.findById(noticeId)
                .orElseThrow(() -> new NoSuchElementException("해당 공지사항을 찾을 수 없습니다."));
        if (categoryRaw != null && !categoryRaw.isBlank()) {
            notice.setCategory(parseStrictEnum(NoticeCategory.class, categoryRaw, notice.getCategory(), "유효하지 않은 공지 분류입니다."));
        }
        String nextTitle = title != null ? XssDecode.cleanXss(title) : notice.getTitle();
        String nextContent = content != null ? XssDecode.cleanXss(content) : notice.getContent();
        validateNoticeFields(nextTitle, nextContent);
        notice.setTitle(nextTitle);
        notice.setContent(nextContent);
        if (pinned != null) {
            notice.setPinned(pinned);
        }
        if (published != null) {
            notice.setPublished(published);
        }
        SystemNotice saved = systemNoticeRepository.save(notice);
        recordAudit(adminEmail, "NOTICE_UPDATE", "NOTICE", saved.getId(),
                "공지/FAQ 수정: " + saved.getTitle(), clientIp);
        return toNoticeMap(saved);
    }

    private void validateNoticeFields(String cleanTitle, String cleanContent) {
        if (cleanTitle == null || cleanTitle.isBlank() || cleanTitle.length() < 2) {
            throw new IllegalArgumentException("공지 제목은 최소 2자 이상 입력해 주세요.");
        }
        if (cleanTitle.length() > MAX_TITLE_LEN) {
            throw new IllegalArgumentException("공지 제목은 최대 200자까지 입력할 수 있습니다.");
        }
        if (cleanContent == null || cleanContent.isBlank() || cleanContent.length() < 5) {
            throw new IllegalArgumentException("공지 내용은 최소 5자 이상 입력해 주세요.");
        }
        if (cleanContent.length() > MAX_NOTICE_CONTENT_LEN) {
            throw new IllegalArgumentException("공지 내용은 최대 10,000자까지 입력할 수 있습니다.");
        }
    }

    public void deleteNotice(String noticeId, String adminEmail, String clientIp) {
        SystemNotice notice = systemNoticeRepository.findById(noticeId)
                .orElseThrow(() -> new NoSuchElementException("해당 공지사항을 찾을 수 없습니다."));
        String title = notice.getTitle();
        systemNoticeRepository.delete(notice);
        recordAudit(adminEmail, "NOTICE_DELETE", "NOTICE", noticeId, "공지/FAQ 삭제: " + title, clientIp);
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listAdminAuditLogs() {
        return adminAuditLogRepository.findTop200ByOrderByCreatedAtDesc()
                .stream().map(this::toAuditLogMap).toList();
    }

    public void recordAudit(String adminEmail, String actionType, String targetType,
                            String targetId, String summary, String clientIp) {
        AdminAuditLog log = new AdminAuditLog();
        log.setAdminEmail(truncate(XssDecode.cleanXss(adminEmail), 100));
        log.setActionType(truncate(actionType, 40));
        log.setTargetType(truncate(targetType, 40));
        log.setTargetId(truncate(targetId, 128));
        log.setSummary(truncate(XssDecode.cleanXss(summary), 300));
        log.setClientIp(truncate(XssDecode.cleanXss(clientIp), 64));
        adminAuditLogRepository.save(log);
    }

    private Map<String, Object> toUserMap(Users u, long deviceCount) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", u.getId());
        m.put("email", u.getEmail());
        m.put("nickname", XssDecode.decodeSafe(u.getNickname()));
        m.put("role", u.getRole().name());
        m.put("provider", u.getProvider() == null || u.getProvider().isBlank() ? "LOCAL" : u.getProvider());
        m.put("deviceCount", deviceCount);
        m.put("createdAt", u.getCreatedAt() != null ? u.getCreatedAt().toString() : "");
        m.put("updatedAt", u.getUpdatedAt() != null ? u.getUpdatedAt().toString() : "");
        return m;
    }

    private Map<String, Object> toDeviceMap(UserDevice d) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", d.getId());
        m.put("deviceId", d.getDeviceId());
        m.put("deviceName", XssDecode.decodeSafe(d.getDeviceName()));
        m.put("deviceRole", d.getDeviceRole().name());
        m.put("ownerId", d.getUsers() != null ? d.getUsers().getId() : "");
        m.put("ownerEmail", d.getUsers() != null ? d.getUsers().getEmail() : "");
        m.put("ownerNickname", d.getUsers() != null ? XssDecode.decodeSafe(d.getUsers().getNickname()) : "");
        m.put("createdAt", d.getCreatedAt() != null ? d.getCreatedAt().toString() : "");
        m.put("updatedAt", d.getUpdatedAt() != null ? d.getUpdatedAt().toString() : "");
        return m;
    }

    private Map<String, Object> toAccessLogMap(DeviceAccessLog l) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", l.getId());
        m.put("ownerEmail", l.getUsers() != null ? l.getUsers().getEmail() : "");
        m.put("deviceId", l.getDeviceId());
        m.put("deviceName", XssDecode.decodeSafe(l.getDeviceNameSnapshot()));
        m.put("eventType", l.getEventType().name());
        m.put("connectionMode", l.getConnectionMode());
        m.put("clientIp", l.getClientIp() != null ? l.getClientIp() : "");
        m.put("createdAt", l.getCreatedAt() != null ? l.getCreatedAt().toString() : "");
        return m;
    }

    private Map<String, Object> toSessionMap(UserRefreshToken t) {
        LocalDateTime now = LocalDateTime.now();
        boolean active = !t.isRevoked() && t.getExpiresAt() != null && t.getExpiresAt().isAfter(now);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", t.getId());
        m.put("ownerEmail", t.getUsers() != null ? t.getUsers().getEmail() : "");
        m.put("deviceId", t.getDeviceId());
        m.put("clientIp", t.getClientIp() != null ? t.getClientIp() : "");
        m.put("active", active);
        m.put("revoked", t.isRevoked());
        m.put("expiresAt", t.getExpiresAt() != null ? t.getExpiresAt().toString() : "");
        m.put("revokedAt", t.getRevokedAt() != null ? t.getRevokedAt().toString() : "");
        m.put("createdAt", t.getCreatedAt() != null ? t.getCreatedAt().toString() : "");
        return m;
    }

    private Map<String, Object> toTicketSummaryMap(SupportTicket t) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", t.getId());
        m.put("reporterEmail", t.getReporterEmail());
        m.put("reporterNickname", XssDecode.decodeSafe(t.getReporterNickname()));
        m.put("category", t.getCategory().name());
        m.put("priority", t.getPriority().name());
        m.put("status", t.getStatus().name());
        m.put("title", XssDecode.decodeSafe(t.getTitle()));
        m.put("assignedAdminEmail", t.getAssignedAdminEmail() != null ? t.getAssignedAdminEmail() : "");
        m.put("createdAt", t.getCreatedAt() != null ? t.getCreatedAt().toString() : "");
        m.put("repliedAt", t.getRepliedAt() != null ? t.getRepliedAt().toString() : "");
        return m;
    }

    private Map<String, Object> toTicketDetailMap(SupportTicket t) {
        Map<String, Object> m = toTicketSummaryMap(t);
        m.put("content", XssDecode.decodeSafe(t.getContent()));
        m.put("deviceInfo", t.getDeviceInfo() != null ? XssDecode.decodeSafe(t.getDeviceInfo()) : "");
        m.put("clientIp", t.getClientIp() != null ? t.getClientIp() : "");
        m.put("adminReply", t.getAdminReply() != null ? XssDecode.decodeSafe(t.getAdminReply()) : "");
        m.put("internalMemo", t.getInternalMemo() != null ? XssDecode.decodeSafe(t.getInternalMemo()) : "");
        m.put("updatedAt", t.getUpdatedAt() != null ? t.getUpdatedAt().toString() : "");
        return m;
    }

    private Map<String, Object> toPublicTicketMap(SupportTicket t) {
        Map<String, Object> m = toTicketSummaryMap(t);
        m.put("content", XssDecode.decodeSafe(t.getContent()));
        m.put("adminReply", t.getAdminReply() != null ? XssDecode.decodeSafe(t.getAdminReply()) : "");
        return m;
    }

    private Map<String, Object> toNoticeMap(SystemNotice n) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", n.getId());
        m.put("category", n.getCategory().name());
        m.put("title", XssDecode.decodeSafe(n.getTitle()));
        m.put("content", XssDecode.decodeSafe(n.getContent()));
        m.put("pinned", n.isPinned());
        m.put("published", n.isPublished());
        m.put("authorEmail", n.getAuthorEmail());
        m.put("createdAt", n.getCreatedAt() != null ? n.getCreatedAt().toString() : "");
        m.put("updatedAt", n.getUpdatedAt() != null ? n.getUpdatedAt().toString() : "");
        return m;
    }

    private Map<String, Object> toAuditLogMap(AdminAuditLog a) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", a.getId());
        m.put("adminEmail", a.getAdminEmail());
        m.put("actionType", a.getActionType());
        m.put("targetType", a.getTargetType());
        m.put("targetId", a.getTargetId() != null ? a.getTargetId() : "");
        m.put("summary", XssDecode.decodeSafe(a.getSummary()));
        m.put("clientIp", a.getClientIp() != null ? a.getClientIp() : "");
        m.put("createdAt", a.getCreatedAt() != null ? a.getCreatedAt().toString() : "");
        return m;
    }

    private static <E extends Enum<E>> E parseStrictEnum(Class<E> enumType, String raw, E fallback, String errorMsg) {
        if (raw == null || raw.isBlank()) return fallback;
        try {
            return Enum.valueOf(enumType, raw.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(errorMsg);
        }
    }

    private static String normalizeFilter(String raw) {
        return raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
    }

    private static String safeLower(String s) {
        return s == null ? "" : s.toLowerCase(Locale.ROOT);
    }

    private static String truncate(String s, int max) {
        if (s == null) return null;
        return s.length() <= max ? s : s.substring(0, max);
    }
}
