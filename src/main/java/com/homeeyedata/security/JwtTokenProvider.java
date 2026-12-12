package com.homeeyedata.security;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.security.Key;
import java.util.Date;

@Component // 💡 핵심: 이 어노테이션이 있어야 스프링이 Bean으로 인식하고 주입해 줍니다.
public class JwtTokenProvider {
    // JWT를 암호화하기 위한 비밀키 (실제 서비스에서는 application.properties에 숨겨서 관리해야 합니다)
    private final Key key;
    private final long tokenValidTime;
    private final long refreshTokenValidTime;

    // 스프링이 빈을 생성할 때 application.properties의 값을 생성자로 밀어 넣어줍니다.
    public JwtTokenProvider(
            @Value("${jwt.secret}") String secretKey,
            @Value("${jwt.expiration-ms:86400000}") long tokenValidTime,
            @Value("${jwt.refresh-expiration-ms:1209600000}") long refreshTokenValidTime) {
        this.key = Keys.hmacShaKeyFor(secretKey.getBytes());
        this.tokenValidTime = tokenValidTime;
        this.refreshTokenValidTime = refreshTokenValidTime;
    }

    // 기존 호환용 토큰 생성
    public String createToken(String email) {
        return createToken(email, null);
    }

    // 로그인/재발급 시 jti(토큰 식별자)가 포함된 JWT 액세스 토큰 생성
    public String createToken(String email, String jti) {
        Date now = new Date();
        var builder = Jwts.builder()
                .setSubject(email) // 토큰에 담을 핵심 정보 (이메일)
                .setIssuedAt(now) // 발급 시간
                .setExpiration(new Date(now.getTime() + tokenValidTime)); // 만료 시간 설정
        if (jti != null && !jti.isBlank()) {
            builder.setId(jti);
        }
        return builder
                .signWith(key, SignatureAlgorithm.HS256) // HS256 알고리즘과 비밀키로 암호화 (서명)
                .compact();
    }

    public long getRefreshTokenValidTimeMs() {
        return refreshTokenValidTime;
    }

    // 💡 추가 1: 토큰에서 사용자 이메일(Subject) 추출하기
    public String getUserEmail(String token) {
        return Jwts.parserBuilder()
                .setSigningKey(key)
                .build()
                .parseClaimsJws(token)
                .getBody()
                .getSubject();
    }

    // 토큰의 jti(고유 식별자) 추출하기 (즉시 무효화 검증용)
    public String getTokenId(String token) {
        return Jwts.parserBuilder()
                .setSigningKey(key)
                .build()
                .parseClaimsJws(token)
                .getBody()
                .getId();
    }

    // 💡 추가 2: 토큰의 유효성 및 만료일자 확인하기
    public boolean validateToken(String token) {
        try {
            Jwts.parserBuilder()
                    .setSigningKey(key)
                    .build()
                    .parseClaimsJws(token);
            return true;
        } catch (Exception e) {
            // 토큰이 조작되었거나, 만료되었거나, 비어있으면 false 반환
            return false;
        }
    }
}
