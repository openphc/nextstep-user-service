package org.openphc.nextstep.user.auth;

import java.util.Map;
import java.util.regex.Pattern;
import org.openphc.nextstep.user.api.ApiError;
import org.openphc.nextstep.user.api.ApiException;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Login API under /api/auth (OPHC-184 path rule). Contract on the Confluence Auth page. */
@RestController
@RequestMapping("/api/auth")
class AuthController {

    // Same rule as masterdata.app_user.phone.
    private static final Pattern PHONE = Pattern.compile("^\\+[1-9][0-9]{7,14}$");
    private static final Pattern OTP = Pattern.compile("^[0-9]{6}$");
    private static final Pattern DEVICE_ID = Pattern.compile("^[A-Za-z0-9_-]{8,128}$");
    private static final Pattern REFRESH_TOKEN = Pattern.compile("^[A-Za-z0-9_-]{20,200}$");

    record OtpRequest(String phone) {}

    record OtpVerify(String phone, String otp, String deviceId) {}

    record Refresh(String refreshToken, String deviceId) {}

    private final AuthService auth;
    private final JwtIssuer jwt;

    AuthController(AuthService auth, JwtIssuer jwt) {
        this.auth = auth;
        this.jwt = jwt;
    }

    @PostMapping("/otp/request")
    ResponseEntity<Void> requestOtp(@RequestBody OtpRequest body) {
        auth.requestOtp(valid(PHONE, body.phone()));
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/otp/verify")
    AuthService.Tokens verifyOtp(@RequestBody OtpVerify body) {
        return auth.verifyOtp(valid(PHONE, body.phone()), valid(OTP, body.otp()), valid(DEVICE_ID, body.deviceId()));
    }

    @PostMapping("/refresh")
    AuthService.Tokens refresh(@RequestBody Refresh body) {
        return auth.refresh(valid(REFRESH_TOKEN, body.refreshToken()), valid(DEVICE_ID, body.deviceId()));
    }

    /** Public keys for other services to validate access tokens; they cache the last good set. */
    @GetMapping("/.well-known/jwks.json")
    Map<String, Object> jwks() {
        return jwt.jwks();
    }

    private static String valid(Pattern pattern, String value) {
        if (value == null || !pattern.matcher(value).matches()) throw new ApiException(ApiError.VALIDATION_FAILED);
        return value;
    }
}
