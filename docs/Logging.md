# Logging

## Configuration

The following environment variables can be used to configure logging

* LOG_LEVEL default value "info" used to configure log level
* LOG_APPENDER default value "STDOUT" produce string formatted logs "CONTAINER" used to produce json formatted logs

## Access log

Set `s3proxy.access-log=true`, or `S3PROXY_ACCESS_LOG=true` for the Docker
image, to log one line for each request once it completes:

```
127.0.0.1 "PUT /bucket/key HTTP/1.1" 200 1000 0 12 "aws-cli/2.36.0"
```

The fields are the client address, the request line, the status, the bytes of
request and response body, the milliseconds taken, and the user agent.  The
path is logged without its query string, which in a presigned URL carries the
access key and the signature.  The lines go to the logger
`org.gaul.s3proxy.access` at the info level.

With `LOG_LEVEL=trace` S3Proxy also logs the headers of each request and the
status and headers of each response.
