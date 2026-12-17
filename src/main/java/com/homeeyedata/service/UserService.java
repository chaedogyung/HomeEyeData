package com.homeeyedata.service;

import com.homeeyedata.constant.Role;
import com.homeeyedata.dto.UserLoginDto;
import com.homeeyedata.entity.Users;
import com.homeeyedata.repository.UsersRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import java.security.SecureRandom;
import java.util.Collections;
import java.util.HexFormat;
import java.util.Locale;
import org.springframework.security.core.userdetails.User;

@Service
@Transactional
@RequiredArgsConstructor
public class UserService implements UserDetailsService {

    private final UsersRepository usersRepository;
    private final PasswordEncoder passwordEncoder;
    private final SecureRandom secureRandom = new SecureRandom();

    public Users saveUser(Users users) {
        validateDuplicateUsers(users);
        return usersRepository.save(users);
    }

    private void validateDuplicateUsers(Users users) {
        Users findUser = usersRepository.findByEmail(users.getEmail());
        if (findUser != null) {
            throw new IllegalStateException("이미 가입된 회원입니다.");
        }

    }

    /**
     * Google OAuth 로그인 시 기존 계정을 조회하거나 최초 로그인 사용자를 자동 회원가입합니다.
     * - Google sub(providerId)로 기존 연동 계정을 우선 조회
     * - 동일한 이메일의 기존 일반(USER) 계정이 있으면 Google 계정을 연동(기존 비밀번호 유지)
     * - 보안 방어:
     *   1) 이미 다른 소셜 식별자(providerId)가 연동된 계정은 덮어쓰지 않고 차단
     *   2) 관리자(ADMIN) 계정에 대한 자동 소셜 연동 차단
     * - 계정이 없으면 무작위 암호화 비밀번호로 신규 USER 계정을 자동 생성
     */
    public Users findOrCreateGoogleUser(String providerId, String rawEmail, String rawNickname) {
        if (providerId == null || providerId.isBlank() || rawEmail == null || rawEmail.isBlank()) {
            throw new IllegalArgumentException("Google 계정 정보가 유효하지 않습니다.");
        }
        String normalizedEmail = rawEmail.trim().toLowerCase(Locale.ROOT);
        String trimmedProviderId = providerId.trim();

        Users byProvider = usersRepository.findByProviderAndProviderId("GOOGLE", trimmedProviderId);
        if (byProvider != null) {
            return byProvider;
        }

        Users byEmail = usersRepository.findByEmail(normalizedEmail);
        if (byEmail != null) {
            if (byEmail.getRole() == Role.ADMIN) {
                throw new IllegalStateException("관리자 계정은 자동 소셜 연동을 지원하지 않습니다.");
            }
            if (byEmail.getProviderId() != null
                    && !byEmail.getProviderId().isBlank()
                    && !byEmail.getProviderId().equals(trimmedProviderId)) {
                throw new IllegalStateException("이미 다른 소셜 계정에 연동된 이메일입니다.");
            }
            byEmail.setProvider("GOOGLE");
            byEmail.setProviderId(trimmedProviderId);
            return usersRepository.save(byEmail);
        }

        String nickname = resolveGoogleNickname(rawNickname, normalizedEmail);
        byte[] randomBytes = new byte[32];
        secureRandom.nextBytes(randomBytes);
        String encodedRandomPassword = passwordEncoder.encode(HexFormat.of().formatHex(randomBytes));

        Users newUser = Users.createGoogleUser(trimmedProviderId, normalizedEmail, nickname, encodedRandomPassword);
        return usersRepository.save(newUser);
    }

    private String resolveGoogleNickname(String rawNickname, String email) {
        String candidate = rawNickname != null ? rawNickname.trim() : "";
        if (candidate.isBlank()) {
            int atIndex = email.indexOf('@');
            candidate = atIndex > 0 ? email.substring(0, atIndex) : "HomeEyeUser";
        }
        return candidate.length() > 50 ? candidate.substring(0, 50) : candidate;
    }

    // userDetail인터페이스가 요구하는 메서드를 구현 (오버라이드)
    @Override
    public UserDetails loadUserByUsername(String email) throws UsernameNotFoundException {
        Users user = usersRepository.findByEmail(email);
        if (user == null) {
            throw new UsernameNotFoundException("사용자를 찾을 수 없습니다: " + email);
        }
        // 스프링 시큐리티의 UserDetails 객체로 변환하여 리턴
        // Users 엔티티와 다른 것이다.
        return new User(
                user.getEmail(),
                user.getPassword(),
                Collections.singleton(new SimpleGrantedAuthority("ROLE_USER")));
    }
}
