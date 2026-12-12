package com.homeeyedata.constant;

/**
 * CCTV 카메라 및 뷰어의 실시간 송출·접속·중계 전환 이벤트 유형을 정의하는 열거형입니다.
 * {@code device_access_log.event_type} 컬럼에 저장되어 보안 감사 이력으로 활용됩니다.
 */
public enum AccessEventType {
    /** 카메라 기기가 WebSocket 시그널링에 연결하여 송출을 시작한 시점 */
    CAMERA_ON,
    /** 카메라 기기의 송출 연결이 종료된 시점 */
    CAMERA_OFF,
    /** 뷰어 기기가 동일 계정 방에 입장하여 실시간 시청을 시작한 시점 */
    VIEWER_JOIN,
    /** 뷰어 기기의 시청 연결이 종료된 시점 */
    VIEWER_LEAVE,
    /** 외부망(CGNAT/방화벽)에서 WebRTC 직접 연결 실패 후 서버 중계 모드로 전환된 시점 */
    RELAY_FALLBACK
}
