package com.homeeyedata.dto;

import com.homeeyedata.constant.DeviceRole;
import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
public class DeviceRegisterDto {
    private String deviceId;
    private String deviceName;
    private DeviceRole deviceRole;
    private boolean forceReplace;
}
