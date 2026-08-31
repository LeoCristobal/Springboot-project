package com.leo.starterkit.auth.service;

import com.leo.starterkit.auth.dto.LoginRequest;
import com.leo.starterkit.auth.dto.LoginResponse;
import com.leo.starterkit.auth.dto.RegisterReponse;
import com.leo.starterkit.auth.dto.RegisterRequest;
import com.leo.starterkit.user.service.UserService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class AuthService {
    private final UserService userService;

    public RegisterReponse register(RegisterRequest request) {
        return userService.registerUser(request);
    }

    public LoginResponse login(LoginRequest request) {
        return userService.loginUser(request);
    }
}
