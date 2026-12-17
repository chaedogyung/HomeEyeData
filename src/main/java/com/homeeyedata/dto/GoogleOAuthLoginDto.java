package com.homeeyedata.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
public class GoogleOAuthLoginDto {

    @NotBlank(message = "Google 사용자 식별자(sub)는 필수입니다.")
    @Size(max = 128, message = "Google 사용자 식별자가 너무 깁니다.")
    private String providerId;

    @NotBlank(message = "이메일은 필수입니다.")
    @Email(message = "유효한 이메일 형식이 아닙니다.")
    @Size(max = 100, message = "이메일이 너무 깁니다.")
    private String email;

    @Size(max = 100, message = "닉네임이 너무 깁니다.")
    private String nickname;

    @Size(max = 128, message = "기기 식별자가 너무 깁니다.")
    private String deviceId;

    @Size(max = 64, message = "클라이언트 IP가 너무 깁니다.")
    private String clientIp;
}
