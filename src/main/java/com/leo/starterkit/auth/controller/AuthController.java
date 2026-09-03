package com.leo.starterkit.auth.controller;

import com.leo.starterkit.auth.dto.LoginRequest;
import com.leo.starterkit.auth.dto.LoginResponse;
import com.leo.starterkit.auth.dto.RegisterReponse;
import com.leo.starterkit.auth.dto.RegisterRequest;
import com.leo.starterkit.auth.service.AuthService;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("${application.auth-endpoint}")
@RequiredArgsConstructor
public class AuthController {
    private final AuthService authService;


    @PostMapping("/register")
    public ResponseEntity<RegisterReponse> register(@Valid @RequestBody RegisterRequest request) {
        System.out.println("REGISTER ENDPOINT HIT");
        return ResponseEntity.ok(authService.register(request));
    }

    @PostMapping("/login")
    public ResponseEntity<LoginResponse> login(@Valid @RequestBody LoginRequest request, HttpServletResponse response) {
        System.out.println("LOGIN ENDPOINT HIT");
        return ResponseEntity.ok(authService.login(request, response));
    }

}
