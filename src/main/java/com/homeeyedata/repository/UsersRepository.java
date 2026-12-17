package com.homeeyedata.repository;

import com.homeeyedata.entity.Users;
import org.springframework.data.jpa.repository.JpaRepository;

public interface UsersRepository extends JpaRepository<Users, String> {
    Users findByEmail(String email);
    Users findByProviderAndProviderId(String provider, String providerId);
}
