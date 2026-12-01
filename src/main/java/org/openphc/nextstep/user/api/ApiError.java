package org.openphc.nextstep.user.api;

import org.springframework.http.HttpStatus;

/**
 * Error codes for the SPICE-style error body (OPHC-184). The name goes in {@code exception};
 * the number in {@code errorCode}. Numbers are first digit HTTP class, then a running number.
 */
public enum ApiError {
    VALIDATION_FAILED(HttpStatus.BAD_REQUEST, 4001, "The request is not valid."),
    OTP_INVALID(HttpStatus.UNAUTHORIZED, 4011, "The OTP is wrong or has expired."),
    REFRESH_INVALID(HttpStatus.UNAUTHORIZED, 4012, "The session has ended. Log in again."),
    USER_INACTIVE(HttpStatus.FORBIDDEN, 4031, "This number is inactive."),
    USER_NOT_FOUND(HttpStatus.NOT_FOUND, 4041, "This number is not registered."),
    RATE_LIMITED(HttpStatus.TOO_MANY_REQUESTS, 4291, "Too many OTP requests. Try again later."),
    OTP_LOCKED(HttpStatus.TOO_MANY_REQUESTS, 4292, "Too many wrong OTPs. Try again later."),
    INTERNAL(HttpStatus.INTERNAL_SERVER_ERROR, 5000, "Something went wrong.");

    public final HttpStatus status;
    public final int code;
    public final String message;

    ApiError(HttpStatus status, int code, String message) {
        this.status = status;
        this.code = code;
        this.message = message;
    }
}
