package com.leo.starterkit.user.service;

import com.leo.starterkit.security.JWTService;
import com.leo.starterkit.user.entity.Token;
import com.leo.starterkit.user.entity.User;
import com.leo.starterkit.user.repository.TokenRepo;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.Base64;
import java.util.Date;

@RequiredArgsConstructor
@Service
public class TokenService {
    private final TokenRepo tokenRepo;
    private final JWTService jwtService;

    public void saveRefreshToken(User user, String rawJwtRefreshToken) {
        Date expiration = jwtService.extractRefreshExpiration(rawJwtRefreshToken);

        Token token = new Token();
        token.setUser(user);
        token.setTokenHash(hash(rawJwtRefreshToken));
        token.setExpiresAt(expiration.toInstant()
                .atZone(ZoneId.systemDefault())
                .toLocalDateTime());
        tokenRepo.save(token);
    }

    public Token validateRefreshToken(String rawJwtRefreshToken) {
        String hashed = hash(rawJwtRefreshToken);

        Token token = tokenRepo.findByTokenHash(hashed)
                .orElseThrow(() -> new IllegalArgumentException("Invalid refresh token"));

        if (token.isRevoked()) {
            throw new IllegalArgumentException("Refresh token has been revoked");
        }
        if (token.isExpired()) {
            throw new IllegalArgumentException("Refresh token has expired");
        }

        return token;
    }

    public boolean validateRefreshTokenBoolean(String rawJwtRefreshToken) {
        String hashed = hash(rawJwtRefreshToken);

        Token token = tokenRepo.findByTokenHash(hashed)
                .orElse(null);

        if (token == null) {
            return false;
        }

        if (token.isRevoked()) {
            return false;
        }

        return !token.isExpired();
    }

    public void revokeToken(Token token) {
        token.setRevokedAt(LocalDateTime.now());
        tokenRepo.save(token);
    }

    public String hash(String rawToken) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashedBytes = digest.digest(rawToken.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(hashedBytes);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm not available", e);
        }
    }
}