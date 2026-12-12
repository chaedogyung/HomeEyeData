package com.homeeyedata.security;
import com.homeeyedata.service.UserRefreshTokenService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.ArrayList;

@RequiredArgsConstructor
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JwtTokenProvider jwtTokenProvider;
    private final UserRefreshTokenService userRefreshTokenService;

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {

        // 1. 요청 헤더에서 JWT 액세스 토큰 추출
        String token = resolveToken(request);

        // 2. 서명/만료 검증 + 서버 DB(user_refresh_token)의 즉시 무효화(revoked) 여부 확인
        if (token != null && jwtTokenProvider.validateToken(token)) {
            String jti = jwtTokenProvider.getTokenId(token);
            if (userRefreshTokenService.isAccessTokenActive(jti)) {
                String email = jwtTokenProvider.getUserEmail(token);
                UsernamePasswordAuthenticationToken authentication =
                        new UsernamePasswordAuthenticationToken(email, null, new ArrayList<>());
                SecurityContextHolder.getContext().setAuthentication(authentication);
            }
        }

        // 3. 다음 필터로 요청 전달
        filterChain.doFilter(request, response);
    }

    //도우미메서드: 헤더에 담긴 "Bearer 토튼값" 에서 "Bearer " 글자를 뗴어내고 순수 토큰만 추출
    private String resolveToken(HttpServletRequest request) {
        String bearerToken = request.getHeader("Authorization");
        if (StringUtils.hasText(bearerToken) && bearerToken.startsWith("Bearer ")) {
            return bearerToken.substring(7); // "Bearer " (7글자) 이후의 문자열만 반환
        }
        return null;
    }


}
