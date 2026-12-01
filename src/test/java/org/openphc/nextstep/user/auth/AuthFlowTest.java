package org.openphc.nextstep.user.auth;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.SignedJWT;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.assertj.MvcTestResult;

/** The main login paths: tokens, rotation, reuse and the error envelope. */
class AuthFlowTest extends AuthTestBase {

    @Test
    void otpLoginGivesAnEs256TokenThatTheJwksVerifies() throws Exception {
        assertThat(requestOtp()).hasStatus(204);

        Map<String, Object> tokens = json(verify(STUB_OTP));

        SignedJWT jwt = SignedJWT.parse((String) tokens.get("accessToken"));
        JWKSet jwks = JWKSet.parse(mvc.get().uri("/api/auth/.well-known/jwks.json").exchange().getResponse().getContentAsString());
        assertThat(jwt.verify(new ECDSAVerifier(jwks.getKeyByKeyId(jwt.getHeader().getKeyID()).toECKey()))).isTrue();
        assertThat(jwt.getJWTClaimsSet().getStringListClaim("roles")).containsExactly("ASHA");
        assertThat(jwt.getJWTClaimsSet().getAudience()).containsExactly("nextstep");
        assertThat(jwt.getJWTClaimsSet().getClaims()).doesNotContainKey("phone");
        assertThat(tokens.get("expiresIn")).isEqualTo(900L);
    }

    @Test
    void refreshRotatesAndAReusedTokenEndsTheDeviceSession() throws Exception {
        String first = login();

        String second = (String) json(refresh(first, DEVICE)).get("refreshToken");
        assertThat(second).isNotEqualTo(first);

        assertError(refresh(first, DEVICE), 401, "REFRESH_INVALID");
        // The reuse revoked the newer token too: a copy of the session exists somewhere.
        assertError(refresh(second, DEVICE), 401, "REFRESH_INVALID");
    }

    @Test
    void theRotatedTokenKeepsTheOriginal90DaySessionCap() throws Exception {
        refresh(login(), DEVICE);

        long distinctCaps = jdbc.sql("SELECT count(DISTINCT expires_at) FROM auth.refresh_token").query(Long.class).single();
        assertThat(distinctCaps).isEqualTo(1);
    }

    @Test
    void anUnregisteredNumberGetsTheSpiceErrorEnvelope() throws Exception {
        MvcTestResult result = post("/api/auth/otp/request", Map.of("phone", "+919000000000"));

        assertError(result, 404, "USER_NOT_FOUND");
        assertThat(json(result)).containsEntry("errorCode", 4041L).containsEntry("status", false).containsKey("dateTime");
    }

    @Test
    void theOtpIsStoredAsAKeyedHashNeverInClear() {
        requestOtp();

        String stored = jdbc.sql("SELECT code_hash FROM auth.otp_challenge").query(String.class).single();
        assertThat(stored).doesNotContain(STUB_OTP).hasSize(64);
    }

    @Test
    void springErrorsKeepTheirStatusInTheEnvelope() throws Exception {
        assertError(mvc.get().uri("/api/auth/otp/request").exchange(), 405, "METHOD_NOT_ALLOWED");
        assertError(mvc.get().uri("/api/nothing-here").exchange(), 404, "NOT_FOUND");
        assertError(mvc.post().uri("/api/auth/otp/request").contentType(MediaType.APPLICATION_JSON).content("{").exchange(),
                400, "VALIDATION_FAILED");
    }

    @Test
    void aMalformedRequestIsAValidationError() throws Exception {
        assertError(verify("12"), 400, "VALIDATION_FAILED");
    }
}
