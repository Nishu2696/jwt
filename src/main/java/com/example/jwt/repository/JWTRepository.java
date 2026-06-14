package com.example.jwt.repository;

import com.example.jwt.entity.JWTEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface JWTRepository extends JpaRepository<JWTEntity, Long> {
    JWTEntity findByUsername(String username);
}
