package com.homeeyedata.controller;

import com.homeeyedata.dto.UsersFormDto;
import com.homeeyedata.entity.Users;
import com.homeeyedata.service.UsersService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/users")
@RequiredArgsConstructor // 핵심 해결책: final 필드의 생성자를 자동으로 만들어줍니다!
public class UsersController {

    private final UsersService usersService;
    private final PasswordEncoder passwordEncoder;

    @PostMapping(value = "/new")
    public ResponseEntity<String> createUser(@RequestBody UsersFormDto usersFormDto){
        try{
            Users users= Users.createUser(usersFormDto, passwordEncoder);
            usersService.saveUser(users);

            return new ResponseEntity<>("회원가입이 성곡적으로 완료되었습니다.",  HttpStatus.CREATED);
        } catch (IllegalStateException e){
            return new ResponseEntity<>(e.getMessage(), HttpStatus.BAD_REQUEST);
        }
    }

}
