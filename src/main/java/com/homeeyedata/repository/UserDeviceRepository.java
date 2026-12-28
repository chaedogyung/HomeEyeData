package com.homeeyedata.repository;

import com.homeeyedata.constant.DeviceRole;
import com.homeeyedata.entity.UserDevice;
import com.homeeyedata.entity.Users;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;
import java.util.Optional;

public interface UserDeviceRepository extends JpaRepository<UserDevice, String> {
    List<UserDevice> findByUsers(Users users);
    List<UserDevice> findByUsersAndDeviceRole(Users users, DeviceRole deviceRole);
    Optional<UserDevice> findByDeviceId(String deviceId);
    Optional<UserDevice> findByDeviceIdAndUsers(String deviceId, Users users);
    List<UserDevice> findAllByOrderByCreatedAtDesc();
    long countByDeviceRole(DeviceRole deviceRole);
}
