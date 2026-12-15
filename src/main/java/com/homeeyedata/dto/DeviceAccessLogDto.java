package com.homeeyedata.dto;

import com.homeeyedata.constant.AccessEventType;
import lombok.Getter;
import lombok.Setter;

/**
 * 최근 CCTV 송출·접속 이력을 화면(BFF)에 반환하기 위한 응답 DTO입니다.
 * 보안상 원본 이메일이나 원본 deviceId는 포함하지 않습니다.
 */
@Getter
@Setter
public class DeviceAccessLogDto {
    /** 로그 PK 식별자 (암호학적 난수 기반 불투명 ID) */
    private String id;
    /** 이벤트 발생 시점의 정제된 기기명 스냅샷 */
    private String deviceName;
    /** 이벤트 유형 */
    private AccessEventType eventType;
    /** 연결 전송 모드 */
    private String connectionMode;
    /** 접속 IP 주소 */
    private String clientIp;
    /** 이벤트 기록 시각 (yyyy-MM-dd HH:mm:ss) */
    private String createdAt;
}
