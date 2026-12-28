package com.homeeyedata.config;

import com.homeeyedata.constant.Role;
import com.homeeyedata.entity.Users;
import com.homeeyedata.repository.UsersRepository;
import com.homeeyedata.security.XssDecode;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * 로컬 설정(application-local.properties) 또는 환경 변수에 초기 관리자 계정이 지정된 경우
 * 서버 기동 시 안전하게 BCrypt 암호화된 {@link Role#ADMIN} 계정을 1회 생성(또는 권한 보장)합니다.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class AdminBootstrapInitializer implements ApplicationRunner {

    private final UsersRepository usersRepository;
    private final PasswordEncoder passwordEncoder;

    @Value("${homeeye.admin.init.id:}")
    private String initAdminId;

    @Value("${homeeye.admin.init.password:}")
    private String initAdminPassword;

    @Value("${homeeye.admin.init.nickname:시스템 관리자}")
    private String initAdminNickname;

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        String adminId = initAdminId != null ? initAdminId.trim() : "";
        String adminPassword = initAdminPassword != null ? initAdminPassword : "";
        if (adminId.isBlank() || adminPassword.isBlank()) {
            return;
        }

        Users existing = usersRepository.findByEmail(adminId);
        if (existing != null) {
            if (existing.getRole() != Role.ADMIN) {
                existing.setRole(Role.ADMIN);
                usersRepository.save(existing);
                log.info("[HomeEyeData] 기존 계정({})에 ADMIN 권한을 부여했습니다.", adminId);
            }
            return;
        }

        Users admin = new Users();
        admin.setEmail(XssDecode.cleanXss(adminId));
        admin.setNickname(XssDecode.cleanXss(initAdminNickname));
        admin.setPassword(passwordEncoder.encode(adminPassword));
        admin.setRole(Role.ADMIN);
        admin.setProvider("LOCAL");
        usersRepository.save(admin);
        log.info("[HomeEyeData] 초기 관리자 계정({})을 생성했습니다.", adminId);
    }
}
