package com.homeeyedata.service;

import com.homeeyedata.constant.DeviceRole;
import com.homeeyedata.dto.DeviceDto;
import com.homeeyedata.dto.DeviceRegisterDto;
import com.homeeyedata.entity.UserDevice;
import com.homeeyedata.entity.Users;
import com.homeeyedata.repository.UserDeviceRepository;
import com.homeeyedata.repository.UsersRepository;
import com.homeeyedata.security.XssDecode;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;

@Service
@Transactional
@RequiredArgsConstructor
public class DeviceService {

    private final UserDeviceRepository userDeviceRepository;
    private final UsersRepository usersRepository;
    private final UserRefreshTokenService userRefreshTokenService;

    public void registerDevice(String email, DeviceRegisterDto dto) {
        Users users = usersRepository.findByEmail(email);
        if (users == null) {
            throw new IllegalArgumentException("User not found");
        }
        if (dto.getDeviceId() == null || dto.getDeviceId().isBlank()) {
            throw new IllegalArgumentException("Device ID is required");
        }

        String safeDeviceName = XssDecode.cleanXss(dto.getDeviceName());
        if (safeDeviceName == null || safeDeviceName.isBlank()) {
            throw new IllegalArgumentException("유효한 기기 이름을 입력해 주세요.");
        }

        // 뷰어(MONITOR)는 계정당 1대의 기기에서만 등록 가능하도록 제한
        if (dto.getDeviceRole() == DeviceRole.MONITOR) {
            List<UserDevice> otherViewers = userDeviceRepository
                    .findByUsersAndDeviceRole(users, DeviceRole.MONITOR)
                    .stream()
                    .filter(d -> !d.getDeviceId().equals(dto.getDeviceId()))
                    .collect(Collectors.toList());

            if (!otherViewers.isEmpty()) {
                if (dto.isForceReplace()) {
                    userDeviceRepository.deleteAll(otherViewers);
                    userDeviceRepository.flush();
                } else {
                    String names = otherViewers.stream()
                            .map(d -> XssDecode.decodeSafe(d.getDeviceName()))
                            .collect(Collectors.joining(", "));
                    throw new IllegalStateException(
                            "이미 뷰어로 등록된 기기(" + names + ")가 있습니다. 뷰어는 1대의 기기에서만 등록할 수 있습니다."
                    );
                }
            }
        }

        Optional<UserDevice> existingDeviceOpt = userDeviceRepository.findByDeviceId(dto.getDeviceId());

        if (existingDeviceOpt.isPresent()) {
            UserDevice existingDevice = existingDeviceOpt.get();
            existingDevice.setUsers(users);
            existingDevice.setDeviceRole(dto.getDeviceRole());
            existingDevice.setDeviceName(safeDeviceName);
        } else {
            UserDevice newDevice = new UserDevice();
            newDevice.setUsers(users);
            newDevice.setDeviceId(dto.getDeviceId());
            newDevice.setDeviceName(safeDeviceName);
            newDevice.setDeviceRole(dto.getDeviceRole());
            userDeviceRepository.save(newDevice);
        }
    }

    public void deleteDevice(String email, String deviceId) {
        Users users = usersRepository.findByEmail(email);
        if (users == null) {
            throw new IllegalArgumentException("User not found");
        }

        UserDevice device = userDeviceRepository.findByDeviceIdAndUsers(deviceId, users)
                .orElseThrow(() -> new IllegalArgumentException("등록된 기기를 찾을 수 없습니다."));
        userRefreshTokenService.revokeDeviceTokens(email, deviceId);
        userDeviceRepository.delete(device);
    }

    /**
     * 로그인한 사용자 소유의 기기 이름(별칭)을 안전하게 변경합니다.
     */
    public DeviceDto renameDevice(String email, String deviceId, String rawNewName) {
        Users users = usersRepository.findByEmail(email);
        if (users == null) {
            throw new IllegalArgumentException("사용자를 찾을 수 없습니다.");
        }
        if (deviceId == null || deviceId.isBlank()) {
            throw new IllegalArgumentException("기기 식별자가 필요합니다.");
        }
        String cleanName = XssDecode.cleanXss(rawNewName);
        if (cleanName == null || cleanName.isBlank()) {
            throw new IllegalArgumentException("변경할 기기 이름을 입력해 주세요.");
        }
        if (cleanName.length() > 60) {
            throw new IllegalArgumentException("기기 이름은 최대 60자까지 입력할 수 있습니다.");
        }

        UserDevice device = userDeviceRepository.findByDeviceIdAndUsers(deviceId, users)
                .orElseThrow(() -> new IllegalArgumentException("등록된 기기를 찾을 수 없습니다."));
        device.setDeviceName(cleanName);
        userDeviceRepository.save(device);

        DeviceDto dto = new DeviceDto();
        dto.setDeviceId(device.getDeviceId());
        dto.setDeviceName(XssDecode.decodeSafe(device.getDeviceName()));
        dto.setDeviceRole(device.getDeviceRole());
        dto.setStatus("UNKNOWN");
        return dto;
    }

    @Transactional(readOnly = true)
    public List<DeviceDto> getUserDevices(String email) {
        Users users = usersRepository.findByEmail(email);
        if (users == null) {
            throw new IllegalArgumentException("User not found");
        }

        List<UserDevice> devices = userDeviceRepository.findByUsers(users);
        return devices.stream().map(d -> {
            DeviceDto dto = new DeviceDto();
            dto.setDeviceId(d.getDeviceId());
            dto.setDeviceName(XssDecode.decodeSafe(d.getDeviceName()));
            dto.setDeviceRole(d.getDeviceRole());
            dto.setStatus("UNKNOWN");
            return dto;
        }).collect(Collectors.toList());
    }

    /**
     * 현재 로그인한 사용자의 계정에 해당 deviceId 가 등록되어 있는지 확인합니다.
     * 다른 계정에 등록된 기기라면 Optional.empty() 를 반환합니다.
     */
    @Transactional(readOnly = true)
    public Optional<DeviceDto> findMyDevice(String email, String deviceId) {
        Users users = usersRepository.findByEmail(email);
        if (users == null) {
            throw new IllegalArgumentException("User not found");
        }

        return userDeviceRepository.findByDeviceIdAndUsers(deviceId, users).map(d -> {
            DeviceDto dto = new DeviceDto();
            dto.setDeviceId(d.getDeviceId());
            dto.setDeviceName(XssDecode.decodeSafe(d.getDeviceName()));
            dto.setDeviceRole(d.getDeviceRole());
            dto.setStatus("UNKNOWN");
            return dto;
        });
    }
}
