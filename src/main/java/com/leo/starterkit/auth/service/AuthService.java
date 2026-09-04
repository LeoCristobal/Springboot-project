package com.leo.starterkit.auth.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.leo.starterkit.auth.dto.*;
import com.leo.starterkit.security.JWTService;
import com.leo.starterkit.user.entity.Token;
import com.leo.starterkit.user.repository.UserRepo;
import com.leo.starterkit.user.service.TokenService;
import com.leo.starterkit.user.service.UserService;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.time.Duration;

@Slf4j
@Service
@RequiredArgsConstructor
public class AuthService {
    private final UserService userService;
    private final TokenService tokenService;
    private final JWTService jwtService;
    private final UserRepo userRepo;
    @Value("${application.auth-endpoint}")
    private String path;

    public RegisterReponse register(RegisterRequest request) {
        return userService.registerUser(request);
    }

    public LoginResponse login(LoginRequest request, HttpServletResponse response) {
        LoginResponse result = userService.loginUser(request);

        ResponseCookie cookie = ResponseCookie.from("refresh_token", result.refreshToken())
                .httpOnly(true)
                .secure(false)
                .path(path)
                .maxAge(Duration.ofDays(7))
                .build();

        response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());

        return result;
    }

    public String logout(String refreshToken) {
        Token token = tokenService.validateRefreshToken(refreshToken);

        tokenService.revokeToken(token);
        return "Logout Successfully!";
    }

    public void refreshToken(HttpServletRequest request, HttpServletResponse response)
            throws IOException {

        Cookie[] cookies = request.getCookies();
        String refreshToken = null;

        if (cookies != null) {
            for (Cookie cookie : cookies) {
                if ("refresh_token".equals(cookie.getName())) {
                    refreshToken = cookie.getValue();
                    break;
                }
            }
        }
    
        if (refreshToken == null) {
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            return;
        }

        String username = jwtService.extractRefreshUsername(refreshToken);

        var user = userRepo.findByUsername(username)
                .orElseThrow(() ->
                        new UsernameNotFoundException("User not found: " + username));

        if (!tokenService.validateRefreshTokenBoolean(refreshToken)) {
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            return;
        }

        if (!jwtService.isRefreshTokenValid(refreshToken, user.getUsername())) {
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            return;
        }

        String accessToken = jwtService.generateAccessToken(username);

        var authResponse = AuthenticationResponse.builder()
                .accessToken(accessToken)
                .build();

        new ObjectMapper().writeValue(response.getOutputStream(), authResponse);
    }
}
