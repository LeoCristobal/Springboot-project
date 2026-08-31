package com.leo.starterkit.user.repository;

import com.leo.starterkit.user.entity.Token;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;
import java.util.UUID;

public interface TokenRepo extends JpaRepository<Token, UUID> {
    Optional<Token> findByTokenHash(String hashed);
}
