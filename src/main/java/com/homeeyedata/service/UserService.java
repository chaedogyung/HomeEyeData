package com.homeeyedata.service;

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
import java.util.Collections;
import org.springframework.security.core.userdetails.User;

@Service
@Transactional
@RequiredArgsConstructor
public class UserService implements UserDetailsService {

    private final UsersRepository usersRepository;
    private final PasswordEncoder passwordEncoder;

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
