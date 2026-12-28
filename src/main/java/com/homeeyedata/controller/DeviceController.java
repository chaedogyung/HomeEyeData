package com.homeeyedata.controller;

import com.homeeyedata.dto.DeviceDto;
import com.homeeyedata.dto.DeviceLookupDto;
import com.homeeyedata.dto.DeviceRegisterDto;
import com.homeeyedata.service.DeviceService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/devices")
@RequiredArgsConstructor
public class DeviceController {

    private final DeviceService deviceService;

    @PostMapping
    public ResponseEntity<String> registerDevice(@RequestBody DeviceRegisterDto dto) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated() || auth.getPrincipal().equals("anonymousUser")) {
            return new ResponseEntity<>("Unauthorized", HttpStatus.UNAUTHORIZED);
        }
        
        String email = auth.getName();
        try {
            deviceService.registerDevice(email, dto);
            return new ResponseEntity<>("Success", HttpStatus.OK);
        } catch (IllegalStateException e) {
            return new ResponseEntity<>(e.getMessage(), HttpStatus.CONFLICT);
        } catch (Exception e) {
            return new ResponseEntity<>(e.getMessage(), HttpStatus.BAD_REQUEST);
        }
    }

    @PostMapping("/list")
    public ResponseEntity<?> getUserDevices() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated() || auth.getPrincipal().equals("anonymousUser")) {
            return new ResponseEntity<>("Unauthorized", HttpStatus.UNAUTHORIZED);
        }

        String email = auth.getName();
        try {
            List<DeviceDto> devices = deviceService.getUserDevices(email);
            return new ResponseEntity<>(devices, HttpStatus.OK);
        } catch (Exception e) {
            return new ResponseEntity<>(e.getMessage(), HttpStatus.BAD_REQUEST);
        }
    }

    /**
     * 현재 기기(deviceId)가 로그인한 계정에 이미 등록되어 있는지 확인합니다.
     * 등록됨 → 200 + DeviceDto, 미등록 → 404
     */
    @PostMapping("/check")
    public ResponseEntity<?> getMyDevice(@RequestBody DeviceLookupDto lookupDto) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated() || auth.getPrincipal().equals("anonymousUser")) {
            return new ResponseEntity<>("Unauthorized", HttpStatus.UNAUTHORIZED);
        }

        if (lookupDto == null || lookupDto.getDeviceId() == null || lookupDto.getDeviceId().isBlank()) {
            return new ResponseEntity<>("Device ID is required", HttpStatus.BAD_REQUEST);
        }

        String email = auth.getName();
        try {
            return deviceService.findMyDevice(email, lookupDto.getDeviceId())
                    .<ResponseEntity<?>>map(dto -> new ResponseEntity<>(dto, HttpStatus.OK))
                    .orElseGet(() -> new ResponseEntity<>("Not registered", HttpStatus.NOT_FOUND));
        } catch (Exception e) {
            return new ResponseEntity<>(e.getMessage(), HttpStatus.BAD_REQUEST);
        }
    }

    /**
     * 로그인한 계정에 등록된 특정 기기를 삭제(등록 해제)합니다.
     */
    @PostMapping("/delete")
    public ResponseEntity<String> deleteMyDevice(@RequestBody DeviceLookupDto lookupDto) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated() || auth.getPrincipal().equals("anonymousUser")) {
            return new ResponseEntity<>("Unauthorized", HttpStatus.UNAUTHORIZED);
        }

        if (lookupDto == null || lookupDto.getDeviceId() == null || lookupDto.getDeviceId().isBlank()) {
            return new ResponseEntity<>("Device ID is required", HttpStatus.BAD_REQUEST);
        }

        String email = auth.getName();
        try {
            deviceService.deleteDevice(email, lookupDto.getDeviceId());
            return new ResponseEntity<>("Deleted", HttpStatus.OK);
        } catch (Exception e) {
            return new ResponseEntity<>(e.getMessage(), HttpStatus.BAD_REQUEST);
        }
    }

    /**
     * 로그인한 계정에 등록된 특정 기기의 이름(별칭)을 변경합니다.
     */
    @PostMapping("/rename")
    public ResponseEntity<?> renameMyDevice(@RequestBody java.util.Map<String, String> body) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated() || auth.getPrincipal().equals("anonymousUser")) {
            return new ResponseEntity<>("Unauthorized", HttpStatus.UNAUTHORIZED);
        }
        String deviceId = body != null ? body.get("deviceId") : null;
        String deviceName = body != null ? body.get("deviceName") : null;
        try {
            DeviceDto updated = deviceService.renameDevice(auth.getName(), deviceId, deviceName);
            return ResponseEntity.ok(updated);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(java.util.Map.of("message", e.getMessage()));
        }
    }
}
