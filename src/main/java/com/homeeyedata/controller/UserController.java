package com.homeeyedata.controller;

import com.homeeyedata.dto.UserLoginDto;
import com.homeeyedata.dto.UserFormDto;
import com.homeeyedata.entity.Users;
import com.homeeyedata.security.JwtTokenProvider;
import com.homeeyedata.service.UserService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.validation.BindingResult;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.annotation.*;
import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/users")
@RequiredArgsConstructor // 핵심 해결책: final 필드의 생성자를 자동으로 만들어줍니다!
public class UserController {

    private final UserService userService;
    private final PasswordEncoder passwordEncoder;
    private final JwtTokenProvider jwtTokenProvider; // JWT 생성기 주입

    @PostMapping(value = "/new")
    public ResponseEntity<String> createUser(@Valid @RequestBody UserFormDto userFormDto, BindingResult bindingResult) {

        //1.Dto의 제약 조건(notblank, email등)을 위반한 에러가 있는지 확인
        if (bindingResult.hasErrors()) {
            Map<String, String> errorMap = new HashMap<>();

            //발생한 모든 에러를 순회하며 "필드명: 에러메시지" 형태로 Map에 담습니다.
            for(FieldError error : bindingResult.getFieldErrors()) {

            }
        }

        try {
            Users users = Users.createUser(userFormDto, passwordEncoder);
            userService.saveUser(users);

            return new ResponseEntity<>("회원가입이 성곡적으로 완료되었습니다.", HttpStatus.CREATED);
        } catch (IllegalStateException e) {
            return new ResponseEntity<>(e.getMessage(), HttpStatus.BAD_REQUEST);
        }
    }

    //로그인API추가
    @PostMapping("/login")
    public ResponseEntity<Map<String, String>> login(@RequestBody UserLoginDto loginDto) {
        boolean isAuthenticated = userService.login(loginDto);

        if (isAuthenticated) {
            // 1. 인증 성공 시 이메일을 기반으로 JWT 토큰 생성
            String token = jwtTokenProvider.createToken(loginDto.getEmail());

            // 2. JSON 형태로 응답하기 위해 Map에 담기
            Map<String, String> response = new HashMap<>();
            response.put("token", token);
            response.put("message", "로그인 성공");

            return new ResponseEntity<>(response, HttpStatus.OK);
        } else {
            Map<String, String> errorResponse = new HashMap<>();
            errorResponse.put("message", "이메일 또는 비밀번호가 일치하지 않습니다");
            return new ResponseEntity<>(errorResponse, HttpStatus.UNAUTHORIZED);
        }
    }
}
