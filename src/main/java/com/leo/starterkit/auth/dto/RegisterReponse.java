package com.leo.starterkit.auth.dto;

import java.util.UUID;

public record RegisterReponse(
        UUID userId,
        String username,
        String email
) {
}
