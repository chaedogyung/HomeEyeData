package com.homeeyedata.dto;

import lombok.Getter;
import lombok.Setter;

/**
 * 리프레시 토큰 회전(Rotation) 재발급 및 로그아웃 무효화 요청에 사용하는 DTO입니다.
 */
@Getter
@Setter
public class RefreshTokenRequestDto {
    /** BFF 서버 세션에만 보관되는 불투명(Opaque) 리프레시 토큰 원문 */
    private String refreshToken;
    /** 토큰과 바인딩된 기기 고유 식별자 */
    private String deviceId;
    /** 재발급 요청 클라이언트 IP (감사 추적용) */
    private String clientIp;
}
