package com.homeeyedata.dto;

import com.homeeyedata.constant.DeviceRole;
import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
public class DeviceDto {
    private String deviceId;
    private String deviceName;
    private DeviceRole deviceRole;
    private String status; // ONLINE or OFFLINE (can be implemented later with signaling server sync)
}
