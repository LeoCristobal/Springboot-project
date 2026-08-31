package com.leo.starterkit.auth.dto;

import java.time.Instant;
import java.util.UUID;

public record RegisterReponse(
        UUID userId,
        String username,
        String email,
        String accessToken,
        String refreshToken,
        String tokenType,
        Instant expiresIAt
) {
}
