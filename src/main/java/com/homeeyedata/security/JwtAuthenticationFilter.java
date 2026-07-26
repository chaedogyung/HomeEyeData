package com.homeeyedata.security;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.ArrayList;

@Component
@RequiredArgsConstructor
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JwtTokenProvider jwtTokenProvider;

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {

        // 1. 프론트엔드가 보낸 요청 헤더에서 JWT 토큰을 빼옵니다.
        String token = resolveToken(request);

        //2. 토큰이 존재하고, 유효성 검사를 통과했다면?
        if(token != null && jwtTokenProvider.validateToken(token)){
            //토큰 안에 들어있던 이메일을 꺼냅니다.
            String email = jwtTokenProvider.getUserEmail(token);

            //3. 스프링 시큐리티에게 "이 사람은 검문소를 통과한 정상적인 회원이다" 라고 인증 도장을 찍어줍니다.\
            // (세번째 인자는 권한(Role) 리스트인데, 현재는 단순화를 위해 빈 리스트를 넣습니다.)
            UsernamePasswordAuthenticationToken authentication =
                    new UsernamePasswordAuthenticationToken(email, null, new ArrayList<>());
            SecurityContextHolder.getContext().setAuthentication(authentication);
        }

        //검문이 끝났으니 다음 필터(또는 컨트롤러)로 요청을 그대로 통과시킵니다.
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
