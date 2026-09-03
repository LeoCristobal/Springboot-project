package com.leo.starterkit.security;

import com.leo.starterkit.user.repository.TokenRepo;
import com.leo.starterkit.user.service.TokenService;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.Nullable;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.logout.LogoutHandler;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;

@Service
@RequiredArgsConstructor
public class LogoutService implements LogoutHandler {
    private final TokenService tokenService;
    private final TokenRepo tokenRepo;
    
    @Override
    public void logout(HttpServletRequest request, HttpServletResponse response, @Nullable Authentication authentication) {
        Cookie[] cookies = request.getCookies();
        String refreshToken = null;
        String hashedToken = null;

        if (cookies != null) {
            for (Cookie cookie : cookies) {
                if (cookie.getName().equals("refresh_token")) {
                    refreshToken = cookie.getValue();
                    break;
                }
            }
        }

        if (refreshToken != null) {
            hashedToken = tokenService.hash(refreshToken);
        }

        if (hashedToken != null) {
            tokenRepo.findByTokenHash(hashedToken).ifPresent(token -> {
                token.setRevokedAt(LocalDateTime.now());
                tokenRepo.save(token);
            });
        }

        SecurityContextHolder.clearContext();
    }
}
