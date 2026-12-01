package org.openphc.nextstep.user.auth;

import org.springframework.boot.context.properties.ConfigurationProperties;

/** Values decided on the Confluence page "Auth: login, OTP and tokens" (OPHC-185). */
@ConfigurationProperties("nextstep.auth")
public record AuthProperties(
        String issuer,
        String audience,
        boolean otpStub,
        String jwtSigningJwk,
        String otpHmacSecret) {}
