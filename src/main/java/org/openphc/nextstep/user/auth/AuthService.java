package org.openphc.nextstep.user.auth;

import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.openphc.nextstep.user.api.ApiError;
import org.openphc.nextstep.user.api.ApiException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * OTP login and refresh-token rotation on the nextstep-database v0.5 tables auth.otp_challenge and
 * auth.refresh_token. Limits are on the Confluence page "Auth: login, OTP and tokens" (OPHC-185).
 *
 * <p>Transactions do not roll back on ApiException, so a failed attempt, a lockout or a reuse
 * revocation is still saved when the error is returned.
 */
@Service
@Transactional(noRollbackFor = ApiException.class)
public class AuthService {

    public record Tokens(String accessToken, String refreshToken, long expiresIn) {}

    static final int MAX_ATTEMPTS = 5;

    private final JdbcClient jdbc;
    private final OtpSender sender;
    private final JwtIssuer jwt;
    private final AuthKeys keys;
    private final SecureRandom random = new SecureRandom();

    AuthService(JdbcClient jdbc, OtpSender sender, JwtIssuer jwt, AuthKeys keys) {
        this.jdbc = jdbc;
        this.sender = sender;
        this.jwt = jwt;
        this.keys = keys;
    }

    public void requestOtp(String phone) {
        lockPhone(phone);
        Boolean active = jdbc.sql("SELECT is_active FROM masterdata.app_user WHERE phone = ?")
                .param(phone).query(Boolean.class).optional()
                .orElseThrow(() -> new ApiException(ApiError.USER_NOT_FOUND));
        if (!active) throw new ApiException(ApiError.USER_INACTIVE);
        if (isLocked(phone)) throw new ApiException(ApiError.OTP_LOCKED);

        // At most 3 requests per 15 minutes per phone, and 30 seconds between two requests.
        boolean limited = jdbc.sql("""
                SELECT count(*) >= 3 OR coalesce(max(created_at) > now() - interval '30 seconds', false)
                FROM auth.otp_challenge
                WHERE phone = ? AND created_at > now() - interval '15 minutes'""")
                .param(phone).query(Boolean.class).single();
        if (limited) throw new ApiException(ApiError.RATE_LIMITED);

        String code = sender.newCode();
        jdbc.sql("""
                INSERT INTO auth.otp_challenge (phone, code_hash, channel, expires_at)
                VALUES (?, ?, ?, now() + interval '5 minutes')""")
                .params(phone, otpHash(phone, code), sender.channel()).update();
        sender.send(phone, code);
    }

    public Tokens verifyOtp(String phone, String otp, String deviceId) {
        lockPhone(phone);
        if (isLocked(phone)) throw new ApiException(ApiError.OTP_LOCKED);

        record Challenge(UUID id, String codeHash, int attempts) {}
        Challenge challenge = jdbc.sql("""
                SELECT id, code_hash, attempts FROM auth.otp_challenge
                WHERE phone = ? AND consumed_at IS NULL AND expires_at > now()
                ORDER BY created_at DESC LIMIT 1""")
                .param(phone).query(Challenge.class).optional()
                .orElseThrow(() -> new ApiException(ApiError.OTP_INVALID));

        if (!MessageDigest.isEqual(bytes(challenge.codeHash()), bytes(otpHash(phone, otp)))) {
            jdbc.sql("UPDATE auth.otp_challenge SET attempts = attempts + 1 WHERE id = ?").param(challenge.id()).update();
            if (isLocked(phone)) {
                jdbc.sql("UPDATE auth.otp_challenge SET consumed_at = now() WHERE id = ?").param(challenge.id()).update();
                throw new ApiException(ApiError.OTP_LOCKED);
            }
            throw new ApiException(ApiError.OTP_INVALID);
        }
        jdbc.sql("UPDATE auth.otp_challenge SET consumed_at = now() WHERE id = ?").param(challenge.id()).update();
        // A successful login clears the failures, so earlier typos don't count towards a later lock.
        jdbc.sql("UPDATE auth.otp_challenge SET attempts = 0 WHERE phone = ? AND created_at > now() - interval '15 minutes'")
                .param(phone).update();

        record User(UUID id, boolean isActive) {}
        User user = jdbc.sql("SELECT id, is_active FROM masterdata.app_user WHERE phone = ?")
                .param(phone).query(User.class).optional()
                .orElseThrow(() -> new ApiException(ApiError.USER_NOT_FOUND));
        if (!user.isActive()) throw new ApiException(ApiError.USER_INACTIVE);
        return issue(user.id(), deviceId, null);
    }

    /**
     * Rotates the refresh token. expires_at holds the absolute 90-day session cap and is carried
     * over unchanged; issued_at gives the 30-day idle limit. So no extra column is needed.
     */
    public Tokens refresh(String refreshToken, String deviceId) {
        record Stored(UUID id, UUID userId, String deviceId, OffsetDateTime expiresAt, String revokedReason, boolean usable) {}
        Stored stored = jdbc.sql("""
                SELECT id, user_id, device_id, expires_at, revoked_reason,
                       revoked_at IS NULL AND expires_at > now() AND issued_at > now() - interval '30 days' AS usable
                FROM auth.refresh_token WHERE token_hash = ? FOR UPDATE""")
                .param(sha256(refreshToken)).query(Stored.class).optional()
                .orElseThrow(() -> new ApiException(ApiError.REFRESH_INVALID));

        if ("rotated".equals(stored.revokedReason())) {
            // A rotated token used again means a copy exists: end every session on that device.
            jdbc.sql("""
                    UPDATE auth.refresh_token SET revoked_at = now(), revoked_reason = 'reused'
                    WHERE revoked_at IS NULL AND user_id = ? AND device_id = ?""")
                    .params(stored.userId(), stored.deviceId()).update();
            throw new ApiException(ApiError.REFRESH_INVALID);
        }
        if (!stored.usable() || !stored.deviceId().equals(deviceId)) {
            throw new ApiException(ApiError.REFRESH_INVALID);
        }
        boolean active = jdbc.sql("SELECT is_active FROM masterdata.app_user WHERE id = ?")
                .param(stored.userId()).query(Boolean.class).single();
        if (!active) {
            jdbc.sql("""
                    UPDATE auth.refresh_token SET revoked_at = now(), revoked_reason = 'deactivated'
                    WHERE revoked_at IS NULL AND user_id = ?""")
                    .param(stored.userId()).update();
            throw new ApiException(ApiError.REFRESH_INVALID);
        }
        jdbc.sql("UPDATE auth.refresh_token SET revoked_at = now(), revoked_reason = 'rotated', last_used_at = now() WHERE id = ?")
                .param(stored.id()).update();
        return issue(stored.userId(), deviceId, stored.expiresAt());
    }

    /** @param sessionCap null for a new login (cap = now + 90 days), else the cap carried over. */
    private Tokens issue(UUID userId, String deviceId, OffsetDateTime sessionCap) {
        var roles = jdbc.sql("""
                SELECT r.code FROM masterdata.user_role ur JOIN masterdata.role r ON r.id = ur.role_id
                WHERE ur.user_id = ? AND r.is_active
                  AND ur.valid_from <= current_date AND (ur.valid_to IS NULL OR ur.valid_to > current_date)
                ORDER BY r.code""")
                .param(userId).query(String.class).list();
        var facilities = jdbc.sql("""
                SELECT facility_id FROM masterdata.user_facility
                WHERE user_id = ? AND valid_from <= current_date AND (valid_to IS NULL OR valid_to > current_date)
                ORDER BY is_primary DESC, facility_id""")
                .param(userId).query(UUID.class).list();

        byte[] secret = new byte[32];
        random.nextBytes(secret);
        String refreshToken = Base64.getUrlEncoder().withoutPadding().encodeToString(secret);
        jdbc.sql("""
                INSERT INTO auth.refresh_token (user_id, device_id, token_hash, expires_at)
                VALUES (?, ?, ?, coalesce(?, now() + interval '90 days'))""")
                .params(userId, deviceId, sha256(refreshToken), sessionCap).update();

        String access = jwt.issue(userId, roles, facilities, Instant.now());
        return new Tokens(access, refreshToken, JwtIssuer.ACCESS_TTL.toSeconds());
    }

    /** Serialises requests for one phone, so parallel calls cannot slip past the limits. */
    private void lockPhone(String phone) {
        jdbc.sql("SELECT pg_advisory_xact_lock(hashtext(?))").param(phone).query().singleRow();
    }

    /**
     * Wrong OTPs are counted per phone, across every challenge of the last 15 minutes, so asking for
     * a new OTP does not reset the count. The lock lifts as those challenges age out of the window.
     */
    private boolean isLocked(String phone) {
        return jdbc.sql("""
                SELECT coalesce(sum(attempts), 0) >= ? FROM auth.otp_challenge
                WHERE phone = ? AND created_at > now() - interval '15 minutes'""")
                .params(MAX_ATTEMPTS, phone).query(Boolean.class).single();
    }

    /** Keyed hash (OPHC-185): a leaked table cannot be brute-forced without the server secret. */
    String otpHash(String phone, String code) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(keys.otpHmacSecret, "HmacSHA256"));
            return HexFormat.of().formatHex(mac.doFinal((phone + ":" + code).getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Refresh tokens are 256 random bits, so a plain hash is enough. */
    static String sha256(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes(value)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }
}
