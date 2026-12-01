package org.openphc.nextstep.user.api;

public class ApiException extends RuntimeException {

    public final ApiError error;

    public ApiException(ApiError error) {
        super(error.name());
        this.error = error;
    }
}
