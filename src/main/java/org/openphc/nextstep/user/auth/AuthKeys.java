package org.openphc.nextstep.user.auth;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.text.ParseException;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

/**
 * The JWT signing key and the OTP HMAC secret. Outside the dev profile both must come from the
 * secret mount, so a misconfigured pod fails at startup instead of signing with a throwaway key.
 */
@Component
public class AuthKeys {

    private static final Logger log = LoggerFactory.getLogger(AuthKeys.class);

    final ECKey signingKey;
    final byte[] otpHmacSecret;

    AuthKeys(AuthProperties props, Environment env) throws JOSEException, ParseException {
        // "dev & !prod": a deployment that sets both profiles must not get the throwaway keys.
        boolean dev = env.matchesProfiles("dev & !prod");
        signingKey = signingKey(props.jwtSigningJwk(), dev);
        otpHmacSecret = hmacSecret(props.otpHmacSecret(), dev);
    }

    private static ECKey signingKey(String jwk, boolean dev) throws JOSEException, ParseException {
        if (jwk != null && !jwk.isBlank()) {
            ECKey key = ECKey.parse(jwk.strip());
            if (!key.isPrivate() || key.getKeyID() == null || !Curve.P_256.equals(key.getCurve())) {
                throw new IllegalStateException("nextstep.auth.jwt-signing-jwk must be a private P-256 key with a kid");
            }
            return key;
        }
        if (!dev) throw new IllegalStateException("nextstep.auth.jwt-signing-jwk is required outside the dev profile");
        log.warn("Dev profile: signing JWTs with a throwaway key; tokens stop working on restart");
        return new ECKeyGenerator(Curve.P_256).keyID("dev-" + UUID.randomUUID()).generate();
    }

    private static byte[] hmacSecret(String secret, boolean dev) {
        if (secret != null && secret.strip().length() >= 32) return secret.strip().getBytes(StandardCharsets.UTF_8);
        if (!dev) throw new IllegalStateException("nextstep.auth.otp-hmac-secret (32+ characters) is required outside the dev profile");
        byte[] random = new byte[32];
        new SecureRandom().nextBytes(random);
        return random;
    }
}
