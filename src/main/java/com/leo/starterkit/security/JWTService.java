package com.leo.starterkit.security;

import com.leo.starterkit.user.entity.UserPrincipal;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;

import static io.jsonwebtoken.Jwts.parser;

@Service
public class JWTService {

    @Value("${application.security.jwt.access-token-secret-key}")
    private String accessSecretKey;

    @Value("${application.security.jwt.access-token-expiration}")
    private long jwtAccessExpiration;

    @Value("${application.security.jwt.refresh-token-expiration}")
    private long refreshExpiration;

    @Value("${application.security.jwt.refresh-token-secret-key}")
    private String refreshSecretKey;

    private SecretKey buildKey(String secret) {
        byte[] keyBytes = Base64.getDecoder().decode(secret);
        return Keys.hmacShaKeyFor(keyBytes);
    }

    // ---- ACCESS TOKEN ----

    public Claims extractAllAccessClaims(String token) {
        return parser()
                .verifyWith(buildKey(accessSecretKey))
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    public <T> T extractAccessClaim(String token, Function<Claims, T> claimsResolver) {
        return claimsResolver.apply(extractAllAccessClaims(token));
    }

    public String extractAccessUsername(String token) {
        return extractAccessClaim(token, Claims::getSubject);
    }

    public Date extractAccessExpiration(String token) {
        return extractAccessClaim(token, Claims::getExpiration);
    }

    public String generateAccessToken(Map<String, Object> extraClaims, String username) {
        return Jwts.builder()
                .claims(extraClaims)
                .subject(username)
                .issuedAt(new Date())
                .expiration(new Date(System.currentTimeMillis() + jwtAccessExpiration))
                .signWith(buildKey(accessSecretKey))
                .compact();
    }

    public String generateAccessToken(String username) {
        return generateAccessToken(new HashMap<>(), username);
    }

    public boolean isAccessTokenExpired(String accessToken) {
        return extractAccessExpiration(accessToken).before(new Date());
    }

    public boolean isAccessTokenValid(String accessToken, UserPrincipal userPrincipal) {
        final String username = extractAccessUsername(accessToken);
        return username.equals(userPrincipal.getUsername()) && !isAccessTokenExpired(accessToken);
    }

    // ---- REFRESH TOKEN ----

    public Claims extractAllRefreshClaims(String token) {
        return parser()
                .verifyWith(buildKey(refreshSecretKey))
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    public <T> T extractRefreshClaim(String token, Function<Claims, T> claimsResolver) {
        return claimsResolver.apply(extractAllRefreshClaims(token));
    }

    public String extractRefreshUsername(String token) {
        return extractRefreshClaim(token, Claims::getSubject);
    }

    public Date extractRefreshExpiration(String token) {
        return extractRefreshClaim(token, Claims::getExpiration);
    }

    public String generateRefreshToken(String username) {
        return Jwts.builder()
                .subject(username)
                .issuedAt(new Date())
                .expiration(new Date(System.currentTimeMillis() + refreshExpiration))
                .signWith(buildKey(refreshSecretKey))
                .compact();
    }

    public boolean isRefreshTokenExpired(String refreshToken) {
        return extractRefreshExpiration(refreshToken).before(new Date());
    }

    public boolean isRefreshTokenValid(String refreshToken, String name) {
        final String username = extractRefreshUsername(refreshToken);
        return username.equals(name) && !isRefreshTokenExpired(refreshToken);
    }
}