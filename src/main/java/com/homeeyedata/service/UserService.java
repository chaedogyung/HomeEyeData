package com.homeeyedata.service;

import com.homeeyedata.dto.UserLoginDto;
import com.homeeyedata.entity.Users;
import com.homeeyedata.repository.UsersRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional
@RequiredArgsConstructor
public class UserService {

    private final UsersRepository usersRepository;
    private final PasswordEncoder passwordEncoder;

    public Users saveUser(Users users){
        validateDuplicateUsers(users);
        return usersRepository.save(users);
    }

    private void validateDuplicateUsers(Users users){
        Users findUser = usersRepository.findByEmail(users.getEmail());
        if(findUser != null){
            throw new IllegalStateException("이미 가입된 회원입니다.");
        }

    }

    // 로그인 검증 로직 추가
// 로그인 검증 로직 추가
    public boolean login(UserLoginDto loginDto) {
        Users findUser = usersRepository.findByEmail(loginDto.getEmail());

        // 회원이 존재하지 않거나 비밀번호가 일치하지 않으면 false 반환
        if (findUser == null) {
            return false;
        }
        return passwordEncoder.matches(loginDto.getPassword(), findUser.getPassword());
    }
}
