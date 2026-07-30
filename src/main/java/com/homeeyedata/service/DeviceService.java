package com.homeeyedata.service;

import com.homeeyedata.dto.DeviceDto;
import com.homeeyedata.dto.DeviceRegisterDto;
import com.homeeyedata.entity.UserDevice;
import com.homeeyedata.entity.Users;
import com.homeeyedata.repository.UserDeviceRepository;
import com.homeeyedata.repository.UsersRepository;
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

    public void registerDevice(String email, DeviceRegisterDto dto) {
        Users users = usersRepository.findByEmail(email);
        if (users == null) {
            throw new IllegalArgumentException("User not found");
        }

        Optional<UserDevice> existingDeviceOpt = userDeviceRepository.findByDeviceId(dto.getDeviceId());
        
        if (existingDeviceOpt.isPresent()) {
            UserDevice existingDevice = existingDeviceOpt.get();
            // Update role if changed
            existingDevice.setDeviceRole(dto.getDeviceRole());
            existingDevice.setDeviceName(dto.getDeviceName());
        } else {
            UserDevice newDevice = new UserDevice();
            newDevice.setUsers(users);
            newDevice.setDeviceId(dto.getDeviceId());
            newDevice.setDeviceName(dto.getDeviceName());
            newDevice.setDeviceRole(dto.getDeviceRole());
            userDeviceRepository.save(newDevice);
        }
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
            dto.setDeviceName(d.getDeviceName());
            dto.setDeviceRole(d.getDeviceRole());
            dto.setStatus("UNKNOWN");
            return dto;
        }).collect(Collectors.toList());
    }
}
