package org.openphc.nextstep.user.auth;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;

/** Sends the OTP. Real SMS or WhatsApp delivery comes with notification-service (OPHC-90, channel in OPHC-87). */
public interface OtpSender {

    /** Stored in auth.otp_challenge.channel: sms, whatsapp or stub. */
    String channel();

    String newCode();

    void send(String phone, String code);

    @Configuration
    class Config {

        static final String STUB_CODE = "123456";

        @Bean
        OtpSender otpSender(AuthProperties props, Environment env) {
            if (!props.otpStub()) {
                throw new IllegalStateException("No OTP channel exists yet (OPHC-90); only the dev profile can start");
            }
            if (!env.matchesProfiles("dev & !prod")) {
                throw new IllegalStateException("The fixed-OTP stub is only allowed with the dev profile");
            }
            return new OtpSender() {
                public String channel() { return "stub"; }
                public String newCode() { return STUB_CODE; }
                public void send(String phone, String code) { /* dev: the code is always 123456 */ }
            };
        }
    }
}
