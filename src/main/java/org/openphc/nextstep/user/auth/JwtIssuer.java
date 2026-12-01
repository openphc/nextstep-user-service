package org.openphc.nextstep.user.auth;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Component;

/** ES256 access tokens with a kid, and the public JWKS other services validate them with (OPHC-185). */
@Component
public class JwtIssuer {

    static final Duration ACCESS_TTL = Duration.ofMinutes(15);

    private final AuthKeys keys;
    private final AuthProperties props;
    private final ECDSASigner signer;

    JwtIssuer(AuthKeys keys, AuthProperties props) throws JOSEException {
        this.keys = keys;
        this.props = props;
        this.signer = new ECDSASigner(keys.signingKey);
    }

    /** No phone number or name in the token: it is readable by anyone who holds it. */
    String issue(UUID userId, List<String> roles, List<UUID> facilities, Instant now) {
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(props.issuer())
                .audience(props.audience())
                .subject(userId.toString())
                .claim("roles", roles)
                .claim("facilities", facilities.stream().map(UUID::toString).toList())
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plus(ACCESS_TTL)))
                .jwtID(UUID.randomUUID().toString())
                .build();
        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.ES256)
                .keyID(keys.signingKey.getKeyID())
                .type(JOSEObjectType.JWT)
                .build();
        SignedJWT jwt = new SignedJWT(header, claims);
        try {
            jwt.sign(signer);
        } catch (JOSEException e) {
            throw new IllegalStateException("Could not sign the access token", e);
        }
        return jwt.serialize();
    }

    // shortcut: publishes the current key only; add the previous public key here before the first 90-day rotation.
    Map<String, Object> jwks() {
        return new JWKSet(keys.signingKey.toPublicJWK()).toJSONObject();
    }
}
