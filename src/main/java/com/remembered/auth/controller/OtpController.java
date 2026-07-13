package com.remembered.auth.controller;

import com.remembered.auth.dto.*;
import com.remembered.auth.service.OtpService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth/otp")
@RequiredArgsConstructor
public class OtpController {

    private final OtpService otpService;

    /**
     * POST /api/auth/otp/send
     *
     * Generate and send a 6-digit OTP to the given phone number.
     * The user must already have an account with this phone number.
     *
     * Request body:
     * { "phone": "+91 98765 43210" }
     *
     * Response 200:
     * {
     *   "success": true,
     *   "message": "OTP sent successfully",
     *   "data": {
     *     "phone": "+9198765 43210",
     *     "expiresInSeconds": 600,
     *     "devOtp": "482931"   ← only present when app.otp.dev-mode=true
     *   }
     * }
     */
    @PostMapping("/send")
    public ResponseEntity<ApiResponse<SendOtpResponse>> sendOtp(
            @Valid @RequestBody SendOtpRequest request
    ) {
        SendOtpResponse response = otpService.sendOtp(request.getPhone());
        return ResponseEntity.ok(ApiResponse.ok("OTP sent successfully", response));
    }

    /**
     * POST /api/auth/otp/verify
     *
     * Verify the OTP and return JWT tokens on success.
     *
     * Request body:
     * { "phone": "+9198765 43210", "otp": "482931" }
     *
     * Response 200:
     * {
     *   "success": true,
     *   "message": "Login successful",
     *   "data": { "accessToken": "eyJ...", "refreshToken": "eyJ...", "user": { ... } }
     * }
     */
    @PostMapping("/verify")
    public ResponseEntity<ApiResponse<AuthResponse>> verifyOtp(
            @Valid @RequestBody VerifyOtpRequest request
    ) {
        AuthResponse authResponse = otpService.verifyOtp(request.getPhone(), request.getOtp());
        return ResponseEntity.ok(ApiResponse.ok("Login successful", authResponse));
    }
}
