package com.leo.starterkit.user.service;

import com.leo.starterkit.auth.dto.LoginRequest;
import com.leo.starterkit.auth.dto.LoginResponse;
import com.leo.starterkit.auth.dto.RegisterReponse;
import com.leo.starterkit.auth.dto.RegisterRequest;
import com.leo.starterkit.exception.UserAlreadyExistsException;
import com.leo.starterkit.security.JWTService;
import com.leo.starterkit.user.entity.Role;
import com.leo.starterkit.user.entity.User;
import com.leo.starterkit.user.repository.TokenRepo;
import com.leo.starterkit.user.repository.UserRepo;
import jakarta.transaction.Transactional;
import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.web.bind.annotation.RequestMapping;


@Service
@RequestMapping
@RequiredArgsConstructor
public class UserService {
    private static final Logger log = LoggerFactory.getLogger(UserService.class);
    private final UserRepo userRepo;
    private final JWTService jwtService;
    private final TokenRepo tokenRepo;
    private final TokenService tokenService;
    private final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder(12);
    private final AuthenticationManager authenticationManager;

    public RegisterReponse registerUser(RegisterRequest request) {
        if (userRepo.existsByUsername(request.getUsername())) {
            log.warn(
                    "Registration failed: username already exists - username={}",
                    request.getUsername()
            );
            throw new UserAlreadyExistsException("Username is already taken");
        }

        if (userRepo.existsByEmail(request.getEmail())) {
            log.warn(
                    "Registration failed: email already exists - email={}",
                    request.getEmail()
            );
            throw new UserAlreadyExistsException("Email is already registered");
        }

        User user = User.builder()
                .username(request.getUsername())
                .email(request.getEmail())
                .password(encoder.encode(request.getPassword()))
                .role(Role.USER)
                .enabled(true)
                .build();

        String accessToken = jwtService.generateAccessToken(user.getUsername());
        String refreshToken = jwtService.generateRefreshToken(user.getUsername());

        User savedUser = userRepo.save(user);
        tokenService.saveRefreshToken(savedUser, refreshToken);

        log.info(
                "User registered successfully - userId={}, username={}",
                savedUser.getId(),
                savedUser.getUsername()
        );

        return new RegisterReponse(
                savedUser.getId(),
                savedUser.getUsername(),
                savedUser.getEmail(),
                accessToken,
                refreshToken,
                "Bearer",
                jwtService.extractAccessExpiration(accessToken).toInstant()// or however you're computing this
        );
    }

    @Transactional
    public LoginResponse loginUser(LoginRequest request) {

        try {
            authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(
                            request.getEmail(),
                            request.getPassword()
                    )
            );
        } catch (Exception e) {
            log.error("Error : {}", e.getMessage());
            e.printStackTrace();
            throw e;
        }

        User user = userRepo.findByEmail(request.getEmail())
                .orElseThrow(() ->
                        new IllegalStateException(
                                "Authenticated user not found"
                        )
                );

        String accessToken =
                jwtService.generateAccessToken(user.getUsername());

        String refreshToken =
                jwtService.generateRefreshToken(user.getUsername());

        tokenService.saveRefreshToken(user, refreshToken);

        return new LoginResponse(
                user.getId(),
                user.getUsername(),
                user.getEmail(),
                accessToken,
                refreshToken,
                "Bearer",
                jwtService
                        .extractAccessExpiration(accessToken)
                        .toInstant()
        );
    }
}
