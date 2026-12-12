package com.homeeyedata.dto;

import lombok.Getter;
import lombok.Setter;

/**
 * 로그인 인증 및 기기별 리프레시 토큰(user_refresh_token) 발급에 사용하는 요청 DTO입니다.
 */
@Getter
@Setter
public class UserLoginDto {

    /** 사용자 로그인 이메일(아이디) */
    private String email;
    /** 사용자 비밀번호 원문 (BCrypt 검증용) */
    private String password;
    /** 로그인 기기 고유 식별자 (기기별 토큰 관리 및 원격 로그아웃 매핑용) */
    private String deviceId;
    /** 로그인 요청 클라이언트 IP */
    private String clientIp;
}
