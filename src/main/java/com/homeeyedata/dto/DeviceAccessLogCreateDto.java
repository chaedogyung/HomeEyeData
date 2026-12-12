package com.homeeyedata.dto;

import com.homeeyedata.constant.AccessEventType;
import lombok.Getter;
import lombok.Setter;

/**
 * HomeEye 시그널링 서버에서 CCTV 송출·접속 이벤트를 HomeEyeData에 기록할 때 사용하는 요청 DTO입니다.
 */
@Getter
@Setter
public class DeviceAccessLogCreateDto {
    /** 이벤트를 발생시킨 기기의 고유 식별자(UUID) */
    private String deviceId;
    /** 이벤트 발생 시점의 기기 이름(스냅샷 저장용) */
    private String deviceName;
    /** 발생한 CCTV 이벤트 유형 (CAMERA_ON / CAMERA_OFF / VIEWER_JOIN / VIEWER_LEAVE / RELAY_FALLBACK) */
    private AccessEventType eventType;
    /** 연결 전송 모드 (SIGNALING / WEBRTC / TURN / SERVER_RELAY) */
    private String connectionMode;
    /** 접속 클라이언트 IP (프록시/Cloudflare 헤더 기준) */
    private String clientIp;
}
