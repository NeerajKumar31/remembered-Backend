package com.remembered.auth.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@JsonInclude(JsonInclude.Include.NON_NULL)
public class SendOtpResponse {

    private String phone;
    private int expiresInSeconds;

    /** Only present in dev mode (app.otp.dev-mode=true). Never set in production. */
    private String devOtp;
}
