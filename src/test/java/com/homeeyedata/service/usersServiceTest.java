package com.homeeyedata.service;

import com.homeeyedata.dto.UserFormDto;
import com.homeeyedata.entity.Users;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.annotation.Rollback;
import org.springframework.test.context.TestPropertySource;
import org.springframework.transaction.annotation.Transactional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

@SpringBootTest
@Transactional
@TestPropertySource("classpath:application.properties")
class usersServiceTest {

    @Autowired
    UserService userService;

    @Autowired
    PasswordEncoder passwordEncoder;

    public Users createMember(){
        UserFormDto userFormDto = new UserFormDto();
        userFormDto.setNickname("test");
        userFormDto.setEmail("livewire0320@gmail.com");
        userFormDto.setPassword("aaop9541!@");
        return Users.createUser(userFormDto, passwordEncoder);
    }

    @Test
    @DisplayName("회원가입 테스트")
    @Rollback(false)
    public void saveUserTest(){
        Users users = createMember();
        Users saveUser = userService.saveUser(users);

        assertEquals(users.getEmail(),saveUser.getEmail());
        assertEquals(users.getNickname(),saveUser.getNickname());
        assertEquals(users.getRole(),saveUser.getRole());
        assertEquals(users.getPassword(),saveUser.getPassword());
    }

    @Test
    @DisplayName("중복 회원 가입 테스트")
    public void saveDuplicateUserTest(){
        Users users1 = createMember();
        Users users2 = createMember();
        userService.saveUser(users1);

        Throwable e = assertThrows(IllegalStateException.class,()->{
            userService.saveUser(users2);});
        assertEquals("이미 가입된 회원입니다.",e.getMessage());
    }
}
