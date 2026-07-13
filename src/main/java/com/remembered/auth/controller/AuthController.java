package com.remembered.auth.controller;

import com.remembered.auth.dto.*;
import com.remembered.auth.service.AuthService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;

    /**
     * POST /api/auth/signup
     *
     * Register a new user.
     *
     * Request body:
     * {
     *   "fullName": "Jane Smith",
     *   "email": "jane@example.com",
     *   "password": "secret123"
     * }
     *
     * Response 201:
     * {
     *   "success": true,
     *   "message": "Account created successfully",
     *   "data": {
     *     "accessToken": "eyJ...",
     *     "refreshToken": "eyJ...",
     *     "tokenType": "Bearer",
     *     "expiresIn": 86400,
     *     "user": { "id": 1, "fullName": "Jane Smith", "email": "jane@example.com", ... }
     *   }
     * }
     */
    @PostMapping("/signup")
    public ResponseEntity<ApiResponse<AuthResponse>> signup(
            @Valid @RequestBody SignupRequest request
    ) {
        AuthResponse authResponse = authService.signup(request);
        return ResponseEntity
                .status(HttpStatus.CREATED)
                .body(ApiResponse.ok("Account created successfully", authResponse));
    }

    /**
     * POST /api/auth/login
     *
     * Authenticate an existing user.
     *
     * Request body:
     * {
     *   "email": "jane@example.com",
     *   "password": "secret123"
     * }
     *
     * Response 200:
     * {
     *   "success": true,
     *   "message": "Login successful",
     *   "data": { "accessToken": "eyJ...", ... }
     * }
     */
    @PostMapping("/login")
    public ResponseEntity<ApiResponse<AuthResponse>> login(
            @Valid @RequestBody LoginRequest request
    ) {
        AuthResponse authResponse = authService.login(request);
        return ResponseEntity.ok(ApiResponse.ok("Login successful", authResponse));
    }

    /**
     * POST /api/auth/refresh
     *
     * Exchange a refresh token for a new access token.
     *
     * Request body:
     * { "refreshToken": "eyJ..." }
     */
    @PostMapping("/refresh")
    public ResponseEntity<ApiResponse<AuthResponse>> refresh(
            @Valid @RequestBody RefreshTokenRequest request
    ) {
        AuthResponse authResponse = authService.refreshToken(request);
        return ResponseEntity.ok(ApiResponse.ok("Token refreshed", authResponse));
    }

    /**
     * GET /api/auth/me
     *
     * Return the authenticated user's profile.
     * Requires: Authorization: Bearer <accessToken>
     */
    @GetMapping("/me")
    public ResponseEntity<ApiResponse<UserDto>> getProfile(
            @AuthenticationPrincipal UserDetails userDetails
    ) {
        UserDto profile = authService.getProfile(userDetails.getUsername());
        return ResponseEntity.ok(ApiResponse.ok("Profile fetched", profile));
    }

    /**
     * GET /api/auth/ping
     *
     * Health-check — no auth required.
     */
    @GetMapping("/ping")
    public ResponseEntity<ApiResponse<String>> ping() {
        return ResponseEntity.ok(ApiResponse.ok("Server is running", "pong"));
    }
}
