package com.homeeyedata.repository;

import com.homeeyedata.constant.Role;
import com.homeeyedata.entity.Users;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface UsersRepository extends JpaRepository<Users, String> {
    Users findByEmail(String email);
    Users findByProviderAndProviderId(String provider, String providerId);
    List<Users> findAllByOrderByCreatedAtDesc();
    long countByRole(Role role);
    long countByProviderIgnoreCase(String provider);
}
