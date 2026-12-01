package org.openphc.nextstep.user.auth;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.util.JSONObjectUtils;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.assertj.MockMvcTester;
import org.springframework.test.web.servlet.assertj.MvcTestResult;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.MountableFile;

/**
 * Login tests on PostgreSQL 18 with the real nextstep-database v0.5 schema (no copied SQL).
 * Locally the schema is read from ../nextstep-database; CI checks it out at a pinned commit.
 * One container for every test class, started once, so the cached Spring context stays valid.
 */
@SpringBootTest
@ActiveProfiles("dev")
@AutoConfigureMockMvc
abstract class AuthTestBase {

    static final Path SCHEMA = Path.of(System.getenv().getOrDefault("NEXTSTEP_DATABASE_DIR", "../nextstep-database/v0.5"));
    static final String PHONE = "+919876543210";
    static final String DEVICE = "0123456789abcdef0123456789abcdef";
    static final String STUB_OTP = "123456";

    @ServiceConnection
    static final PostgreSQLContainer postgres = withSchema(new PostgreSQLContainer("postgres:18-alpine"));

    static {
        postgres.start();
    }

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

    MvcTestResult requestOtp() {
        return post("/api/auth/otp/request", Map.of("phone", PHONE));
    }

    MvcTestResult verify(String otp) {
        return post("/api/auth/otp/verify", Map.of("phone", PHONE, "otp", otp, "deviceId", DEVICE));
    }

    MvcTestResult refresh(String refreshToken, String deviceId) {
        return post("/api/auth/refresh", Map.of("refreshToken", refreshToken, "deviceId", deviceId));
    }

    /** Logs in with the stub OTP and returns the refresh token. */
    String login() throws Exception {
        assertThat(requestOtp()).hasStatus(204);
        return (String) json(verify(STUB_OTP)).get("refreshToken");
    }

    /** Moves every OTP request back in time, e.g. past the 30 s cooldown. */
    void ageChallenges(String interval) {
        jdbc.sql("UPDATE auth.otp_challenge SET created_at = created_at - ?::interval").param(interval).update();
    }

    MvcTestResult post(String uri, Map<String, String> body) {
        return mvc.post().uri(uri).contentType(MediaType.APPLICATION_JSON)
                .content(JSONObjectUtils.toJSONString(Map.copyOf(body))).exchange();
    }

    static Map<String, Object> json(MvcTestResult result) throws Exception {
        return JSONObjectUtils.parse(result.getResponse().getContentAsString());
    }

    static void assertError(MvcTestResult result, int status, String exception) throws Exception {
        assertThat(result).hasStatus(status);
        assertThat(json(result)).containsEntry("exception", exception);
    }
}
