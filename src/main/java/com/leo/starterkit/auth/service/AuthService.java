package com.leo.starterkit.auth.service;

import com.leo.starterkit.auth.dto.LoginRequest;
import com.leo.starterkit.auth.dto.LoginResponse;
import com.leo.starterkit.auth.dto.RegisterReponse;
import com.leo.starterkit.auth.dto.RegisterRequest;
import com.leo.starterkit.user.entity.Token;
import com.leo.starterkit.user.service.TokenService;
import com.leo.starterkit.user.service.UserService;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Service;

import java.time.Duration;

@Slf4j
@Service
@RequiredArgsConstructor
public class AuthService {
    private final UserService userService;
    private final TokenService tokenService;
    @Value("${application.auth-endpoint}")
    private String path;
    public RegisterReponse register(RegisterRequest request) {
        return userService.registerUser(request);
    }

    public LoginResponse login(LoginRequest request, HttpServletResponse response) {
        LoginResponse result =  userService.loginUser(request);

        ResponseCookie cookie = ResponseCookie.from("refresh_token", result.refreshToken())
                .httpOnly(true)
                .secure(true)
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
}
