package com.homeeyedata.service;

import com.homeeyedata.constant.AccessEventType;
import com.homeeyedata.dto.DeviceAccessLogCreateDto;
import com.homeeyedata.dto.DeviceAccessLogDto;
import com.homeeyedata.entity.DeviceAccessLog;
import com.homeeyedata.entity.UserDevice;
import com.homeeyedata.entity.Users;
import com.homeeyedata.repository.DeviceAccessLogRepository;
import com.homeeyedata.repository.UserDeviceRepository;
import com.homeeyedata.repository.UsersRepository;
import com.homeeyedata.security.XssDecode;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;

/**
 * CCTV 송출·뷰어 접속 감사 이력({@code device_access_log})의 기록 및 조회 비즈니스 로직을 담당합니다.
 * 저장/조회 시 {@link XssDecode} 를 적용해 기기명·IP·연결 모드에 대한 Stored XSS 를 차단합니다.
 */
@Service
@Transactional
@RequiredArgsConstructor
public class DeviceAccessLogService {

    private static final DateTimeFormatter DISPLAY_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private final DeviceAccessLogRepository accessLogRepository;
    private final UsersRepository usersRepository;
    private final UserDeviceRepository userDeviceRepository;

    /**
     * 전달받은 CCTV 이벤트를 검증·정제한 뒤 {@code device_access_log} 테이블에 저장합니다.
     * 등록된 기기가 있으면 FK({@code user_device_id})를 연결하고, 기기 삭제 후에도 이력이 남도록
     * 기기명 스냅샷({@code device_name_snapshot})을 함께 보관합니다.
     */
    public void recordEvent(String email, DeviceAccessLogCreateDto dto) {
        Users user = usersRepository.findByEmail(email);
        if (user == null || dto == null || dto.getEventType() == null) {
            return;
        }

        String rawDeviceId = (dto.getDeviceId() == null || dto.getDeviceId().isBlank())
                ? "unknown"
                : dto.getDeviceId().trim();
        if (rawDeviceId.length() > 128) {
            rawDeviceId = rawDeviceId.substring(0, 128);
        }

        Optional<UserDevice> deviceOpt = userDeviceRepository.findByDeviceIdAndUsers(rawDeviceId, user);

        String fallbackName = defaultDeviceName(dto.getEventType());
        String candidateName = deviceOpt.map(UserDevice::getDeviceName).orElse(dto.getDeviceName());
        String safeName = XssDecode.cleanXss(candidateName);
        if (safeName == null || safeName.isBlank()) {
            safeName = fallbackName;
        }
        if (safeName.length() > 100) {
            safeName = safeName.substring(0, 100);
        }

        String safeMode = XssDecode.cleanXss(dto.getConnectionMode());
        if (safeMode == null || safeMode.isBlank()) {
            safeMode = "SIGNALING";
        }
        if (safeMode.length() > 30) {
            safeMode = safeMode.substring(0, 30);
        }

        String safeIp = XssDecode.cleanXss(dto.getClientIp());
        if (safeIp != null && safeIp.length() > 64) {
            safeIp = safeIp.substring(0, 64);
        }

        DeviceAccessLog log = new DeviceAccessLog();
        log.setUsers(user);
        log.setUserDevice(deviceOpt.orElse(null));
        log.setDeviceId(rawDeviceId);
        log.setDeviceNameSnapshot(safeName);
        log.setEventType(dto.getEventType());
        log.setConnectionMode(safeMode);
        log.setClientIp(safeIp);
        accessLogRepository.save(log);
    }

    @Transactional(readOnly = true)
    public List<DeviceAccessLogDto> getRecentLogs(String email) {
        Users user = usersRepository.findByEmail(email);
        if (user == null) {
            throw new IllegalArgumentException("User not found");
        }
        return accessLogRepository.findTop30ByUsersOrderByCreatedAtDesc(user).stream()
                .map(log -> {
                    DeviceAccessLogDto dto = new DeviceAccessLogDto();
                    dto.setId(log.getId());
                    dto.setDeviceName(XssDecode.decodeSafe(log.getDeviceNameSnapshot()));
                    dto.setEventType(log.getEventType());
                    dto.setConnectionMode(XssDecode.decodeSafe(log.getConnectionMode()));
                    dto.setClientIp(XssDecode.decodeSafe(log.getClientIp()));
                    dto.setCreatedAt(log.getCreatedAt() != null ? log.getCreatedAt().format(DISPLAY_FMT) : "");
                    return dto;
                })
                .collect(Collectors.toList());
    }

    private String defaultDeviceName(AccessEventType eventType) {
        return switch (eventType) {
            case CAMERA_ON, CAMERA_OFF -> "카메라";
            case VIEWER_JOIN, VIEWER_LEAVE, RELAY_FALLBACK -> "뷰어";
        };
    }
}
