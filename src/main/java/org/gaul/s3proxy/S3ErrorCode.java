/*
 * Copyright 2014-2026 Andrew Gaul <andrew@gaul.org>
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.gaul.s3proxy;

import static java.util.Objects.requireNonNull;

import java.util.Arrays;
import java.util.Map;

import com.google.common.base.CaseFormat;
import com.google.common.collect.ImmutableMap;

import jakarta.servlet.http.HttpServletResponse;

import org.jspecify.annotations.Nullable;

/**
 * List of S3 error codes.  Reference:
 * http://docs.aws.amazon.com/AmazonS3/latest/API/ErrorResponses.html
 */
public enum S3ErrorCode {
    ACCESS_DENIED(HttpServletResponse.SC_FORBIDDEN, "Forbidden"),
    AUTHORIZATION_QUERY_PARAMETERS_ERROR(HttpServletResponse.SC_BAD_REQUEST,
            "Query-string authentication parameters are malformed."),
    BAD_DIGEST(HttpServletResponse.SC_BAD_REQUEST, "Bad Request"),
    BUCKET_ALREADY_EXISTS(HttpServletResponse.SC_FORBIDDEN,
            "The requested bucket name is not available." +
            " The bucket namespace is shared by all users of the system." +
            " Please select a different name and try again."),
    BUCKET_ALREADY_OWNED_BY_YOU(HttpServletResponse.SC_CONFLICT,
            "Your previous request to create the named bucket" +
            " succeeded and you already own it."),
    BUCKET_NOT_EMPTY(HttpServletResponse.SC_CONFLICT,
            "The bucket you tried to delete is not empty"),
    ENTITY_TOO_LARGE(HttpServletResponse.SC_BAD_REQUEST,
            "Your proposed upload exceeds the maximum allowed object size."),
    ENTITY_TOO_SMALL(HttpServletResponse.SC_BAD_REQUEST,
            "Your proposed upload is smaller than the minimum allowed size"),
    EXPIRED_TOKEN(HttpServletResponse.SC_BAD_REQUEST,
            "The provided token has expired."),
    INCOMPLETE_BODY(HttpServletResponse.SC_BAD_REQUEST,
            "You did not provide the number of bytes specified by the" +
            " Content-Length HTTP header."),
    INTERNAL_ERROR(HttpServletResponse.SC_INTERNAL_SERVER_ERROR,
            "An internal error occurred. Try again."),
    INVALID_ACCESS_KEY_ID(HttpServletResponse.SC_FORBIDDEN, "Forbidden"),
    INVALID_ACTION(HttpServletResponse.SC_BAD_REQUEST,
            "The action or operation requested is invalid."),
    INVALID_ARGUMENT(HttpServletResponse.SC_BAD_REQUEST, "Bad Request"),
    INVALID_BUCKET_NAME(HttpServletResponse.SC_BAD_REQUEST,
            "The specified bucket is not valid."),
    INVALID_CLIENT_TOKEN_ID(HttpServletResponse.SC_FORBIDDEN,
            "The security token included in the request is invalid."),
    INVALID_CORS_ORIGIN(HttpServletResponse.SC_BAD_REQUEST,
            "Insufficient information. Origin request header needed."),
    INVALID_CORS_METHOD(HttpServletResponse.SC_BAD_REQUEST,
            "The specified Access-Control-Request-Method is not valid."),
    INVALID_DIGEST(HttpServletResponse.SC_BAD_REQUEST, "Bad Request"),
    INVALID_LOCATION_CONSTRAINT(HttpServletResponse.SC_BAD_REQUEST,
            "The specified location constraint is not valid. For" +
            " more information about Regions, see How to Select" +
            " a Region for Your Buckets."),
    INVALID_RANGE(HttpServletResponse.SC_REQUESTED_RANGE_NOT_SATISFIABLE,
            "The requested range is not satisfiable"),
    INVALID_PART_NUMBER(
            HttpServletResponse.SC_REQUESTED_RANGE_NOT_SATISFIABLE,
            "The requested partnumber is not satisfiable"),
    INVALID_PART(HttpServletResponse.SC_BAD_REQUEST,
            "One or more of the specified parts could not be found." +
            "  The part may not have been uploaded, or the specified entity" +
            " tag may not match the part's entity tag."),
    INVALID_PART_ORDER(HttpServletResponse.SC_BAD_REQUEST,
            "The list of parts was not in ascending order. Parts must be" +
            " ordered by part number."),
    INVALID_POLICY_DOCUMENT(HttpServletResponse.SC_BAD_REQUEST,
            "The content of the form does not meet the conditions specified" +
            " in the policy document."),
    INVALID_REQUEST(HttpServletResponse.SC_BAD_REQUEST, "Bad Request"),
    INVALID_STORAGE_CLASS(HttpServletResponse.SC_BAD_REQUEST,
            "The storage class you specified is not valid."),
    INVALID_TOKEN(HttpServletResponse.SC_BAD_REQUEST,
            "The provided token is malformed or otherwise invalid."),
    INVALID_U_R_I(HttpServletResponse.SC_BAD_REQUEST,
            "Couldn't parse the specified URI."),
    KEY_TOO_LONG_ERROR(HttpServletResponse.SC_BAD_REQUEST,
            "Your key is too long"),
    MALFORMED_A_C_L_ERROR(HttpServletResponse.SC_BAD_REQUEST,
            "The XML you provided was not well-formed or did not validate" +
            " against our published schema."),
    MALFORMED_P_O_S_T_REQUEST(HttpServletResponse.SC_BAD_REQUEST,
            "The body of your POST request is not well-formed" +
            " multipart/form-data."),
    MALFORMED_POLICY_DOCUMENT(HttpServletResponse.SC_BAD_REQUEST,
            "The policy document is malformed or uses unsupported" +
            " elements."),
    MALFORMED_X_M_L(HttpServletResponse.SC_BAD_REQUEST,
            "The XML you provided was not well-formed or did not validate" +
            " against our published schema."),
    MAX_MESSAGE_LENGTH_EXCEEDED(HttpServletResponse.SC_BAD_REQUEST,
            "Your request was too big."),
    MAX_POST_PRE_DATA_LENGTH_EXCEEDED_ERROR(HttpServletResponse.SC_BAD_REQUEST,
            "Your POST request fields preceding the upload file were too" +
            " large."),
    METHOD_NOT_ALLOWED(HttpServletResponse.SC_METHOD_NOT_ALLOWED,
            "Method Not Allowed"),
    MISSING_ACTION(HttpServletResponse.SC_BAD_REQUEST,
            "The request is missing an action."),
    MISSING_SECURITY_HEADER(HttpServletResponse.SC_BAD_REQUEST,
            "Your request was missing a required header"),
    MISSING_CONTENT_LENGTH(HttpServletResponse.SC_LENGTH_REQUIRED,
            "Length Required"),
    NO_SUCH_BUCKET(HttpServletResponse.SC_NOT_FOUND,
            "The specified bucket does not exist"),
    NO_SUCH_KEY(HttpServletResponse.SC_NOT_FOUND,
            "The specified key does not exist."),
    NO_SUCH_POLICY(HttpServletResponse.SC_NOT_FOUND,
            "The specified bucket does not have a bucket policy."),
    NO_SUCH_UPLOAD(HttpServletResponse.SC_NOT_FOUND, "Not Found"),
    NOT_IMPLEMENTED(HttpServletResponse.SC_NOT_IMPLEMENTED,
            "A header you provided implies functionality that is not" +
            " implemented."),
    PRECONDITION_FAILED(HttpServletResponse.SC_PRECONDITION_FAILED,
            "At least one of the preconditions you specified did not hold."),
    REQUEST_TIME_TOO_SKEWED(HttpServletResponse.SC_FORBIDDEN, "Forbidden"),
    REQUEST_TIMEOUT(HttpServletResponse.SC_BAD_REQUEST, "Bad Request"),
    SERVICE_UNAVAILABLE(HttpServletResponse.SC_SERVICE_UNAVAILABLE,
            "Service is unable to handle request."),
    SIGNATURE_DOES_NOT_MATCH(HttpServletResponse.SC_FORBIDDEN, "Forbidden"),
    SLOW_DOWN(HttpServletResponse.SC_SERVICE_UNAVAILABLE,
            "Please reduce your request rate."),
    UNEXPECTED_CONTENT(HttpServletResponse.SC_BAD_REQUEST,
            "This request does not support content"),
    VALIDATION_ERROR(HttpServletResponse.SC_BAD_REQUEST,
            "The request did not satisfy a parameter constraint."),
    X_AMZ_CONTENT_S_H_A_256_MISMATCH(HttpServletResponse.SC_BAD_REQUEST,
            "The provided 'x-amz-content-sha256' header does not match what" +
            " was computed.");

    private static final Map<String, S3ErrorCode> BY_ERROR_CODE =
            Arrays.stream(values()).collect(ImmutableMap.toImmutableMap(
                    S3ErrorCode::getErrorCode, e -> e));

    private final String errorCode;
    private final int httpStatusCode;
    private final String message;

    S3ErrorCode(int httpStatusCode, String message) {
        this.errorCode = CaseFormat.UPPER_UNDERSCORE.to(CaseFormat.UPPER_CAMEL,
                name());
        this.httpStatusCode = httpStatusCode;
        this.message = requireNonNull(message);
    }

    String getErrorCode() {
        return errorCode;
    }

    /** The constant whose code this is, or null for one S3Proxy has none of. */
    @Nullable
    static S3ErrorCode fromErrorCode(@Nullable String errorCode) {
        return errorCode == null ? null : BY_ERROR_CODE.get(errorCode);
    }

    int getHttpStatusCode() {
        return httpStatusCode;
    }

    String getMessage() {
        return message;
    }

    @Override
    public String toString() {
        return getHttpStatusCode() + " " + getErrorCode() + " " + getMessage();
    }
}
