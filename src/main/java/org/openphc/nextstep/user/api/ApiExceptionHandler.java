package org.openphc.nextstep.user.api;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.context.request.WebRequest;
import org.springframework.web.servlet.mvc.method.annotation.ResponseEntityExceptionHandler;

/** Every error leaves as the SPICE envelope (OPHC-184); stack traces stay in the log. */
@RestControllerAdvice
public class ApiExceptionHandler extends ResponseEntityExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(ApiExceptionHandler.class);

    public record ErrorMessage(long dateTime, boolean status, int errorCode, String message, String exception) {}

    @ExceptionHandler(ApiException.class)
    ResponseEntity<Object> api(ApiException e) {
        return body(e.error.status, e.error.code, e.error.message, e.error.name());
    }

    @ExceptionHandler(Exception.class)
    ResponseEntity<Object> unexpected(Exception e) {
        log.error("Unexpected error", e);
        ApiError error = ApiError.INTERNAL;
        return body(error.status, error.code, error.message, error.name());
    }

    /** Spring's own errors (404, 405, 415, unreadable body) keep their status, in the same envelope. */
    @Override
    protected ResponseEntity<Object> handleExceptionInternal(
            Exception e, Object body, HttpHeaders headers, HttpStatusCode status, WebRequest request) {
        if (status.value() == 400) {
            ApiError error = ApiError.VALIDATION_FAILED;
            return body(error.status, error.code, error.message, error.name());
        }
        HttpStatus known = HttpStatus.resolve(status.value());
        String name = known != null ? known.name() : "HTTP_" + status.value();
        return body(status, status.value() * 10, name.replace('_', ' ').toLowerCase(), name);
    }

    private static ResponseEntity<Object> body(HttpStatusCode status, int code, String message, String exception) {
        return ResponseEntity.status(status)
                .body(new ErrorMessage(System.currentTimeMillis(), false, code, message, exception));
    }
}
