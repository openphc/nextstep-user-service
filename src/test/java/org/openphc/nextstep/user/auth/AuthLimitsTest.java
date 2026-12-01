package org.openphc.nextstep.user.auth;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * OPHC-126: the limits decided in OPHC-185 (Confluence "Auth: login, OTP and tokens").
 * Time is moved by editing timestamps in the database, never by sleeping.
 */
class AuthLimitsTest extends AuthTestBase {

    // --- OTP requests: 30 s cooldown, at most 3 per 15 minutes per phone ---

    @Test
    void aSecondRequestWithin30SecondsIsRateLimited() throws Exception {
        assertThat(requestOtp()).hasStatus(204);

        assertError(requestOtp(), 429, "RATE_LIMITED");
    }

    @Test
    void theFourthRequestIn15MinutesIsRateLimitedUntilTheWindowPasses() throws Exception {
        for (int i = 0; i < 3; i++) {
            assertThat(requestOtp()).hasStatus(204);
            ageChallenges("1 minute");
        }

        assertError(requestOtp(), 429, "RATE_LIMITED");

        ageChallenges("15 minutes");
        assertThat(requestOtp()).hasStatus(204);
    }

    // --- Wrong OTPs: 5 per phone lock it for 15 minutes ---

    @Test
    void theFifthWrongOtpLocksTheNumberEvenForTheRightOtp() throws Exception {
        requestOtp();
        for (int i = 0; i < 4; i++) assertError(verify("000000"), 401, "OTP_INVALID");

        assertError(verify("000000"), 429, "OTP_LOCKED");
        assertError(verify(STUB_OTP), 429, "OTP_LOCKED");
        ageChallenges("1 minute");
        assertError(requestOtp(), 429, "OTP_LOCKED");
    }

    @Test
    void askingForANewOtpDoesNotResetTheWrongAttemptCount() throws Exception {
        requestOtp();
        for (int i = 0; i < 4; i++) assertError(verify("000000"), 401, "OTP_INVALID");
        ageChallenges("1 minute");
        assertThat(requestOtp()).hasStatus(204);

        assertError(verify("000000"), 429, "OTP_LOCKED");
    }

    @Test
    void theLockLiftsAfter15Minutes() throws Exception {
        requestOtp();
        for (int i = 0; i < 5; i++) verify("000000");

        ageChallenges("16 minutes");

        assertThat(requestOtp()).hasStatus(204);
        assertThat(verify(STUB_OTP)).hasStatusOk();
    }

    @Test
    void aSuccessfulLoginClearsEarlierWrongAttempts() throws Exception {
        requestOtp();
        for (int i = 0; i < 3; i++) verify("000000");
        assertThat(verify(STUB_OTP)).hasStatusOk();

        ageChallenges("1 minute");
        requestOtp();
        for (int i = 0; i < 2; i++) assertError(verify("000000"), 401, "OTP_INVALID");
    }

    @Test
    void anExpiredOtpIsRejected() throws Exception {
        requestOtp();
        jdbc.sql("UPDATE auth.otp_challenge SET expires_at = now() - interval '1 second'").update();

        assertError(verify(STUB_OTP), 401, "OTP_INVALID");
    }

    @Test
    void anOtpCanBeUsedOnlyOnce() throws Exception {
        requestOtp();
        assertThat(verify(STUB_OTP)).hasStatusOk();

        assertError(verify(STUB_OTP), 401, "OTP_INVALID");
    }

    // --- Deactivated users ---

    @Test
    void aDeactivatedNumberGetsNoOtp() throws Exception {
        deactivate();

        assertError(requestOtp(), 403, "USER_INACTIVE");
        assertThat(jdbc.sql("SELECT count(*) FROM auth.otp_challenge").query(Long.class).single()).isZero();
    }

    @Test
    void aUserDeactivatedAfterRequestingAnOtpCannotUseIt() throws Exception {
        requestOtp();
        deactivate();

        assertError(verify(STUB_OTP), 403, "USER_INACTIVE");
    }

    @Test
    void deactivationEndsTheSessionAtTheNextRefreshAndRevokesEveryToken() throws Exception {
        String refreshToken = login();
        deactivate();

        assertError(refresh(refreshToken, DEVICE), 401, "REFRESH_INVALID");
        List<String> reasons = jdbc.sql("SELECT revoked_reason FROM auth.refresh_token").query(String.class).list();
        assertThat(reasons).containsOnly("deactivated");
    }

    // --- Refresh tokens: 30-day idle limit, 90-day cap, bound to the device ---

    @Test
    void aRefreshTokenUnusedFor30DaysIsRejected() throws Exception {
        String refreshToken = login();
        jdbc.sql("UPDATE auth.refresh_token SET issued_at = now() - interval '31 days'").update();

        assertError(refresh(refreshToken, DEVICE), 401, "REFRESH_INVALID");
    }

    @Test
    void theSessionEndsAtThe90DayCapEvenIfUsedEveryDay() throws Exception {
        String refreshToken = login();
        jdbc.sql("UPDATE auth.refresh_token SET expires_at = now() - interval '1 second'").update();

        assertError(refresh(refreshToken, DEVICE), 401, "REFRESH_INVALID");
    }

    @Test
    void aRefreshTokenFromAnotherDeviceIsRejectedWithoutEndingTheRealSession() throws Exception {
        String refreshToken = login();

        assertError(refresh(refreshToken, "another-device-0000000000000000"), 401, "REFRESH_INVALID");
        assertThat(refresh(refreshToken, DEVICE)).hasStatusOk();
    }

    @Test
    void anUnknownRefreshTokenIsRejected() throws Exception {
        assertError(refresh("not-a-token-we-ever-issued-xxxxx", DEVICE), 401, "REFRESH_INVALID");
    }

    private void deactivate() {
        jdbc.sql("UPDATE masterdata.app_user SET is_active = false, deactivated_at = now() WHERE phone = ?")
                .param(PHONE).update();
    }
}
