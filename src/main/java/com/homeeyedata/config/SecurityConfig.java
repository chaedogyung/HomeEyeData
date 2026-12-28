package com.homeeyedata.config;

import com.homeeyedata.security.JwtAuthenticationFilter;
import com.homeeyedata.security.JwtTokenProvider;
import com.homeeyedata.service.UserRefreshTokenService;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy; // 추가됨
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;

import java.util.Arrays;

@Configuration
@EnableWebSecurity
@RequiredArgsConstructor
public class SecurityConfig {

    private final JwtTokenProvider jwtTokenProvider;
    private final UserRefreshTokenService userRefreshTokenService;

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {

        http
                // 1. CORS 허용 설정
                .cors(cors -> cors.configurationSource(corsConfigurationSource()))

                // 2. CSRF 보호 비활성화 (REST API의 표준)
                .csrf(csrf -> csrf.disable())

                // 3. ✨핵심 추가: 스프링 시큐리티가 세션을 생성하지 않도록 무상태(Stateless) 설정
                .sessionManagement(session -> session
                        .sessionCreationPolicy(SessionCreationPolicy.STATELESS)
                )

                // 4. HTTP 요청에 대한 권한 설정
                .authorizeHttpRequests(auth -> auth
                        // 회원가입, 로그인, 리프레시 토큰 재발급, 관리자 로그인(내부 시크릿+ADMIN 역할 검증), 공개 공지 API 허용
                        .requestMatchers("/users/**", "/api/admin/auth/**", "/api/support/notices").permitAll()
                        // 그 외의 API는 인증된 사용자(유효한 JWT 토큰을 가진 사람)만 접근 가능
                        .anyRequest().authenticated()
                )

                 // ✨ 핵심: 스프링 시큐리티의 기본 인증 필터 앞에 우리가 만든 JWT 필터를 먼저 실행하도록 설정!
                .addFilterBefore(new JwtAuthenticationFilter(jwtTokenProvider, userRefreshTokenService),
                UsernamePasswordAuthenticationFilter.class);

        return http.build();
    }

    // CORS 세부 설정 빈 (기존 코드와 완벽히 동일하여 유지)
    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration configuration = new CorsConfiguration();
        // 핸드폰(로컬 IP) 접속 등을 모두 허용하기 위해 와일드카드(*) 패턴 사용
        configuration.setAllowedOriginPatterns(Arrays.asList("*"));
        configuration.setAllowedMethods(Arrays.asList("GET", "POST", "PUT", "DELETE", "OPTIONS"));
        configuration.setAllowedHeaders(Arrays.asList("*"));
        configuration.setAllowCredentials(true);

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", configuration);

        return source;
    }

    // 비밀번호 암호화 빈 (기존 코드 유지)
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    // 인증 매니저 빈 등록 (UserController에서 사용)
    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration authenticationConfiguration) throws Exception {
        return authenticationConfiguration.getAuthenticationManager();
    }
}