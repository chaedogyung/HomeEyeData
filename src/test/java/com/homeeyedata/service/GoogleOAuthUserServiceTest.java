package com.homeeyedata.service;

import com.homeeyedata.constant.Role;
import com.homeeyedata.entity.Users;
import com.homeeyedata.repository.UsersRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class GoogleOAuthUserServiceTest {

    @Mock
    private UsersRepository usersRepository;

    @Mock
    private PasswordEncoder passwordEncoder;

    @InjectMocks
    private UserService userService;

    @Test
    void createsNewGoogleUserOnFirstLogin() {
        when(usersRepository.findByProviderAndProviderId("GOOGLE", "google-sub-123")).thenReturn(null);
        when(usersRepository.findByEmail("newuser@gmail.com")).thenReturn(null);
        when(passwordEncoder.encode(anyString())).thenReturn("encoded-random-pw");
        when(usersRepository.save(any(Users.class))).thenAnswer(inv -> inv.getArgument(0));

        Users created = userService.findOrCreateGoogleUser("google-sub-123", "NewUser@gmail.com", "홍길동");

        assertEquals("newuser@gmail.com", created.getEmail());
        assertEquals("홍길동", created.getNickname());
        assertEquals("GOOGLE", created.getProvider());
        assertEquals("google-sub-123", created.getProviderId());
        assertEquals(Role.USER, created.getRole());
        assertEquals("encoded-random-pw", created.getPassword());
    }

    @Test
    void linksExistingLocalAccountWithSameEmail() {
        Users existing = new Users();
        existing.setEmail("existing@gmail.com");
        existing.setNickname("기존회원");
        existing.setPassword("existing-bcrypt-hash");
        existing.setRole(Role.USER);
        existing.setProvider("LOCAL");

        when(usersRepository.findByProviderAndProviderId("GOOGLE", "google-sub-999")).thenReturn(null);
        when(usersRepository.findByEmail("existing@gmail.com")).thenReturn(existing);
        when(usersRepository.save(any(Users.class))).thenAnswer(inv -> inv.getArgument(0));

        Users linked = userService.findOrCreateGoogleUser("google-sub-999", "existing@gmail.com", "구글이름");

        assertSame(existing, linked);
        assertEquals("GOOGLE", linked.getProvider());
        assertEquals("google-sub-999", linked.getProviderId());
        assertEquals("existing-bcrypt-hash", linked.getPassword());
        assertEquals("기존회원", linked.getNickname());
    }

    @Test
    void blocksAccountTakeoverWhenEmailAlreadyLinkedToDifferentProviderId() {
        Users existing = new Users();
        existing.setEmail("victim@gmail.com");
        existing.setRole(Role.USER);
        existing.setProvider("GOOGLE");
        existing.setProviderId("victim-original-sub");

        when(usersRepository.findByProviderAndProviderId("GOOGLE", "attacker-sub")).thenReturn(null);
        when(usersRepository.findByEmail("victim@gmail.com")).thenReturn(existing);

        assertThrows(IllegalStateException.class,
                () -> userService.findOrCreateGoogleUser("attacker-sub", "victim@gmail.com", "Attacker"));
        verify(usersRepository, never()).save(any());
    }

    @Test
    void blocksAutomaticSocialLinkingForAdminAccounts() {
        Users admin = new Users();
        admin.setEmail("admin@gmail.com");
        admin.setRole(Role.ADMIN);
        admin.setProvider("LOCAL");

        when(usersRepository.findByProviderAndProviderId("GOOGLE", "attacker-sub")).thenReturn(null);
        when(usersRepository.findByEmail("admin@gmail.com")).thenReturn(admin);

        assertThrows(IllegalStateException.class,
                () -> userService.findOrCreateGoogleUser("attacker-sub", "admin@gmail.com", "Attacker"));
        verify(usersRepository, never()).save(any());
    }
}
