package com.homeeyedata.service;

import com.homeeyedata.constant.DeviceRole;
import com.homeeyedata.dto.DeviceDto;
import com.homeeyedata.entity.UserDevice;
import com.homeeyedata.entity.Users;
import com.homeeyedata.repository.UserDeviceRepository;
import com.homeeyedata.repository.UsersRepository;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class DeviceServiceRenameTest {

    @Mock private UserDeviceRepository userDeviceRepository;
    @Mock private UsersRepository usersRepository;
    @Mock private UserRefreshTokenService userRefreshTokenService;

    @InjectMocks
    private DeviceService deviceService;

    @Test
    @DisplayName("기기 이름 변경: XSS 제거·길이 제한(60자)·소유자 검증 확인")
    void renameDeviceSanitizesAndValidates() {
        Users owner = new Users();
        owner.setEmail("owner@test.com");

        UserDevice device = new UserDevice();
        device.setUsers(owner);
        device.setDeviceId("dev-uuid-1");
        device.setDeviceName("기존 카메라");
        device.setDeviceRole(DeviceRole.CAMERA);

        when(usersRepository.findByEmail("owner@test.com")).thenReturn(owner);
        when(userDeviceRepository.findByDeviceIdAndUsers("dev-uuid-1", owner)).thenReturn(Optional.of(device));
        when(userDeviceRepository.save(any(UserDevice.class))).thenAnswer(inv -> inv.getArgument(0));

        DeviceDto updated = deviceService.renameDevice("owner@test.com", "dev-uuid-1", "<script>alert(1)</script>현관 CCTV");
        assertEquals("현관 CCTV", updated.getDeviceName());

        // 60자 초과 차단
        assertThrows(IllegalArgumentException.class, () ->
                deviceService.renameDevice("owner@test.com", "dev-uuid-1", "가".repeat(61)));

        // 타인 소유 기기 차단
        when(userDeviceRepository.findByDeviceIdAndUsers("other-dev", owner)).thenReturn(Optional.empty());
        assertThrows(IllegalArgumentException.class, () ->
                deviceService.renameDevice("owner@test.com", "other-dev", "이름"));
    }
}
