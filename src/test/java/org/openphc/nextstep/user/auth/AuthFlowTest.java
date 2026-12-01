package org.openphc.nextstep.user.auth;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jwt.SignedJWT;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.assertj.MockMvcTester;
import org.springframework.test.web.servlet.assertj.MvcTestResult;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.MountableFile;

/**
 * Login end to end on PostgreSQL 18 with the real nextstep-database v0.5 schema (no copied SQL).
 * Locally the schema is read from ../nextstep-database; CI checks it out at a pinned commit.
 */
@SpringBootTest
@ActiveProfiles("dev")
@AutoConfigureMockMvc
@Testcontainers
class AuthFlowTest {

    static final Path SCHEMA = Path.of(System.getenv().getOrDefault("NEXTSTEP_DATABASE_DIR", "../nextstep-database/v0.5"));
    static final String PHONE = "+919876543210";
    static final String DEVICE = "0123456789abcdef0123456789abcdef";

    @Container
    @ServiceConnection
    static final PostgreSQLContainer postgres = withSchema(new PostgreSQLContainer("postgres:18-alpine"));

    static PostgreSQLContainer withSchema(PostgreSQLContainer container) {
        for (String file : new String[] {"001_schema.sql", "002_scope_and_rls.sql", "003_reference_data.sql"}) {
            Path sql = SCHEMA.resolve(file);
            if (!Files.exists(sql)) throw new IllegalStateException("Schema not found: " + sql.toAbsolutePath()
                    + ". Clone openphc/nextstep-database next to this repo or set NEXTSTEP_DATABASE_DIR.");
            container.withCopyFileToContainer(MountableFile.forHostPath(sql), "/docker-entrypoint-initdb.d/" + file);
        }
        return container;
    }

    @Autowired MockMvcTester mvc;
    @Autowired JdbcClient jdbc;

    @BeforeEach
    void seedAsha() {
        jdbc.sql("TRUNCATE auth.otp_challenge, auth.refresh_token").update();
        jdbc.sql("DELETE FROM masterdata.user_role").update();
        jdbc.sql("DELETE FROM masterdata.app_user").update();
        jdbc.sql("INSERT INTO masterdata.app_user (name, phone) VALUES ('Test ASHA', ?)").param(PHONE).update();
        jdbc.sql("""
                INSERT INTO masterdata.user_role (user_id, role_id)
                SELECT u.id, r.id FROM masterdata.app_user u, masterdata.role r WHERE u.phone = ? AND r.code = 'ASHA'""")
                .param(PHONE).update();
    }

    @Test
    void otpLoginGivesAnEs256TokenThatTheJwksVerifies() throws Exception {
        assertThat(post("/api/auth/otp/request", Map.of("phone", PHONE))).hasStatus(204);

        Map<String, Object> tokens = json(post("/api/auth/otp/verify", Map.of("phone", PHONE, "otp", "123456", "deviceId", DEVICE)));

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
        post("/api/auth/otp/request", Map.of("phone", PHONE));
        String first = (String) json(post("/api/auth/otp/verify", Map.of("phone", PHONE, "otp", "123456", "deviceId", DEVICE))).get("refreshToken");

        String second = (String) json(post("/api/auth/refresh", Map.of("refreshToken", first, "deviceId", DEVICE))).get("refreshToken");
        assertThat(second).isNotEqualTo(first);

        assertError(post("/api/auth/refresh", Map.of("refreshToken", first, "deviceId", DEVICE)), 401, "REFRESH_INVALID");
        // The reuse revoked the newer token too: a copy of the session exists somewhere.
        assertError(post("/api/auth/refresh", Map.of("refreshToken", second, "deviceId", DEVICE)), 401, "REFRESH_INVALID");
    }

    @Test
    void theRotatedTokenKeepsTheOriginal90DaySessionCap() throws Exception {
        post("/api/auth/otp/request", Map.of("phone", PHONE));
        String first = (String) json(post("/api/auth/otp/verify", Map.of("phone", PHONE, "otp", "123456", "deviceId", DEVICE))).get("refreshToken");
        post("/api/auth/refresh", Map.of("refreshToken", first, "deviceId", DEVICE));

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
        post("/api/auth/otp/request", Map.of("phone", PHONE));

        String stored = jdbc.sql("SELECT code_hash FROM auth.otp_challenge").query(String.class).single();
        assertThat(stored).doesNotContain("123456").hasSize(64);
    }

    @Test
    void askingForANewOtpDoesNotResetTheWrongAttemptCount() throws Exception {
        post("/api/auth/otp/request", Map.of("phone", PHONE));
        for (int i = 0; i < 4; i++) {
            assertError(post("/api/auth/otp/verify", Map.of("phone", PHONE, "otp", "000000", "deviceId", DEVICE)), 401, "OTP_INVALID");
        }
        jdbc.sql("UPDATE auth.otp_challenge SET created_at = created_at - interval '1 minute'").update(); // past the 30 s cooldown
        assertThat(post("/api/auth/otp/request", Map.of("phone", PHONE))).hasStatus(204);

        assertError(post("/api/auth/otp/verify", Map.of("phone", PHONE, "otp", "000000", "deviceId", DEVICE)), 429, "OTP_LOCKED");
        assertError(post("/api/auth/otp/verify", Map.of("phone", PHONE, "otp", "123456", "deviceId", DEVICE)), 429, "OTP_LOCKED");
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
        assertError(post("/api/auth/otp/verify", Map.of("phone", PHONE, "otp", "12", "deviceId", DEVICE)), 400, "VALIDATION_FAILED");
    }

    private MvcTestResult post(String uri, Map<String, String> body) {
        return mvc.post().uri(uri).contentType(MediaType.APPLICATION_JSON)
                .content(JSONObjectUtils.toJSONString(Map.copyOf(body))).exchange();
    }

    private static Map<String, Object> json(MvcTestResult result) throws Exception {
        return JSONObjectUtils.parse(result.getResponse().getContentAsString());
    }

    private static void assertError(MvcTestResult result, int status, String exception) throws Exception {
        assertThat(result).hasStatus(status);
        assertThat(json(result)).containsEntry("exception", exception);
    }
}
