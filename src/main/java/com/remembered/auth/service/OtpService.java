package com.remembered.auth.service;

import com.remembered.auth.dto.*;
import com.remembered.auth.entity.OtpRecord;
import com.remembered.auth.entity.User;
import com.remembered.auth.repository.OtpRepository;
import com.remembered.auth.repository.UserRepository;
import com.remembered.auth.security.JwtUtil;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Optional;

@Slf4j
@Service
@RequiredArgsConstructor
public class OtpService {

    private final OtpRepository otpRepository;
    private final UserRepository userRepository;
    private final JwtUtil jwtUtil;

    @Value("${app.otp.expiry-minutes:10}")
    private int otpExpiryMinutes;

    @Value("${app.otp.resend-cooldown-seconds:60}")
    private int resendCooldownSeconds;

    @Value("${app.otp.dev-mode:true}")
    private boolean devMode;

    @Value("${twilio.account-sid:}")
    private String twilioAccountSid;

    @Value("${twilio.auth-token:}")
    private String twilioAuthToken;

    @Value("${twilio.from-number:}")
    private String twilioFromNumber;

    private static final SecureRandom RANDOM = new SecureRandom();

    // ── Send OTP ──────────────────────────────────────────────────────────────

    @Transactional
    public SendOtpResponse sendOtp(String phone) {
        String normalizedPhone = normalizePhone(phone);

        // Ensure the user exists before sending an OTP
        userRepository.findByPhone(normalizedPhone)
                .orElseThrow(() -> new BadCredentialsException(
                        "No account found for " + phone + ". Please sign up first."));

        // Cooldown: block if a valid OTP was sent too recently
        Optional<OtpRecord> existing =
                otpRepository.findTopByPhoneAndUsedFalseOrderByCreatedAtDesc(normalizedPhone);

        if (existing.isPresent() && !existing.get().isExpired()) {
            LocalDateTime cooldownEnd = existing.get().getCreatedAt()
                    .plusSeconds(resendCooldownSeconds);
            if (LocalDateTime.now().isBefore(cooldownEnd)) {
                long secondsLeft = java.time.Duration.between(
                        LocalDateTime.now(), cooldownEnd).getSeconds();
                throw new IllegalStateException(
                        "Please wait " + secondsLeft + " seconds before requesting a new OTP.");
            }
        }

        // Invalidate any old OTPs for this phone
        otpRepository.deleteAllByPhone(normalizedPhone);

        // Generate and persist new OTP
        String code = generateCode();
        OtpRecord record = OtpRecord.builder()
                .phone(normalizedPhone)
                .otpCode(code)
                .expiresAt(LocalDateTime.now().plusMinutes(otpExpiryMinutes))
                .build();
        otpRepository.save(record);

        // Send SMS
        if (devMode || twilioAccountSid.isBlank()) {
            log.info("═══════════════════════════════════════");
            log.info("  [DEV MODE] OTP for {}: {}", normalizedPhone, code);
            log.info("═══════════════════════════════════════");
        } else {
            sendSmsTwilio(normalizedPhone, buildSmsBody(code));
        }

        return SendOtpResponse.builder()
                .phone(normalizedPhone)
                .expiresInSeconds(otpExpiryMinutes * 60)
                .devOtp(devMode ? code : null)
                .build();
    }

    // ── Verify OTP ────────────────────────────────────────────────────────────

    @Transactional
    public AuthResponse verifyOtp(String phone, String otp) {
        String normalizedPhone = normalizePhone(phone);

        OtpRecord record = otpRepository
                .findTopByPhoneAndUsedFalseOrderByCreatedAtDesc(normalizedPhone)
                .orElseThrow(() -> new BadCredentialsException(
                        "No OTP found for this number. Please request a new one."));

        if (record.isExpired()) {
            throw new BadCredentialsException(
                    "OTP has expired. Please request a new one.");
        }

        if (!record.getOtpCode().equals(otp)) {
            throw new BadCredentialsException("Incorrect OTP. Please try again.");
        }

        // Mark as used
        record.setUsed(true);
        otpRepository.save(record);

        // Clean up remaining OTPs
        otpRepository.deleteAllByPhone(normalizedPhone);

        // Fetch user and issue JWT
        User user = userRepository.findByPhone(normalizedPhone)
                .orElseThrow(() -> new BadCredentialsException("User account not found."));

        log.info("Phone OTP login successful: {}", normalizedPhone);

        String accessToken  = jwtUtil.generateAccessToken(user);
        String refreshToken = jwtUtil.generateRefreshToken(user);

        return AuthResponse.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .expiresIn(jwtUtil.getExpirationSeconds())
                .user(toUserDto(user))
                .build();
    }

    // ── Scheduled cleanup — runs every hour ──────────────────────────────────

    @Scheduled(fixedDelay = 3_600_000)
    @Transactional
    public void purgeExpiredOtps() {
        otpRepository.deleteExpiredBefore(LocalDateTime.now());
        log.debug("Purged expired OTP records.");
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private String generateCode() {
        return String.format("%06d", RANDOM.nextInt(1_000_000));
    }

    /** Strip spaces/dashes for consistent phone storage */
    private String normalizePhone(String phone) {
        return phone.replaceAll("[\\s\\-()]", "");
    }

    private String buildSmsBody(String code) {
        return "Your Remembered verification code is: " + code
                + ". Valid for " + otpExpiryMinutes + " minutes. Do not share it with anyone.";
    }

    private void sendSmsTwilio(String to, String body) {
        try {
            com.twilio.Twilio.init(twilioAccountSid, twilioAuthToken);
            com.twilio.rest.api.v2010.account.Message.creator(
                    new com.twilio.type.PhoneNumber(to),
                    new com.twilio.type.PhoneNumber(twilioFromNumber),
                    body
            ).create();
            log.info("SMS sent to {}", to);
        } catch (Exception e) {
            log.error("Twilio SMS failed for {}: {}", to, e.getMessage());
            throw new RuntimeException("Failed to send OTP SMS. Please try again.");
        }
    }

    private UserDto toUserDto(User user) {
        return UserDto.builder()
                .id(user.getId())
                .fullName(user.getFullName())
                .email(user.getEmail())
                .phone(user.getPhone())
                .role(user.getRole().name())
                .createdAt(user.getCreatedAt())
                .build();
    }
}
