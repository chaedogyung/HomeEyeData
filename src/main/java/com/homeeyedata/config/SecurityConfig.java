package com.homeeyedata.config;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;

@Configuration // 스프링의 설정 클래스임을 명시
@EnableWebSecurity
public class SecurityConfig {

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {

        http
                // REST API 서버는 세션(Session) 기반 인증을 사용하지 않고 상태를 유지하지 않으므로 CSRF 보호를 비활성화합니다.
                .csrf(csrf -> csrf.disable())

                // HTTP 요청에 대한 권한 설정
                .authorizeHttpRequests(auth -> auth
                        // 회원가입 API("/users/new" 등)는 외부에서 권한 없이 데이터를 보낼 수 있어야 하므로 접근을 허용(permitAll)합니다.
                        .requestMatchers("/users/**").permitAll()

                        // 그 외의 API 요청이 생긴다면 인증된 사용자(또는 서버)만 접근하도록 설정합니다.
                        .anyRequest().authenticated()
                );

        return http.build();
    }

    /**
     * UsersController 등에서 @Autowired로 주입받아 사용할 수 있도록
     * BCryptPasswordEncoder를 스프링 빈(Bean)으로 등록합니다.
     */
    @Bean
    public PasswordEncoder passwordEncoder(){
        return new BCryptPasswordEncoder();
    }
}