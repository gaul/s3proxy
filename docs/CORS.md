# CORS

S3Proxy has basic CORS preflight and actual request/response handling. It can be configured within the properties
file (and corresponding ENV variables for Docker):

```
s3proxy.cors-allow-origins=https://example\.com https://.+\.example\.com https://example\.cloud
s3proxy.cors-allow-methods=GET PUT
s3proxy.cors-allow-headers=Accept Content-Type
s3proxy.cors-allow-credential=true
```

Each origin is a regular expression that must match the whole `Origin` header.
A dot matches only a dot, escaped or not, unless a quantifier follows it as in
`.+` or `.*`.  A properties file drops a single backslash, so any other escape
must be doubled there, e.g., `\\d`.

CORS cannot be configured per bucket. `s3proxy.cors-allow-all=true` will accept any origin and header.
Actual CORS requests are supported for GET, PUT, POST, HEAD and DELETE methods.
`s3proxy.cors-allow-methods` applies to actual requests as well as preflights:
a response carries CORS headers only when both the origin and the request
method are allowed.
Cross-origin sharing is opt-in: a proxy with no CORS configuration, including
one built through `S3Proxy.Builder` without `corsRules`, shares nothing.
Responses that depend on the request `Origin` carry `Vary: Origin` so that
shared caches do not serve one origin's response to another.

## Checking the Host header

A web page can also point its own DNS name at a proxy that only its visitor
reaches (DNS rebinding), which makes its requests same-origin and exempt from
CORS.  A proxy with `s3proxy.authorization=none` whose endpoints are all
loopback addresses therefore answers 403 to a request whose `Host` is not a
name it goes by: an IP address, `localhost` and names under it, the hosts of
`s3proxy.endpoint` and `s3proxy.secure-endpoint`, `s3proxy.virtual-host` and
names under it, and the space-separated names in `s3proxy.allowed-hosts`:

```
s3proxy.allowed-hosts=s3.example.com storage.internal
```

Setting that property makes any other proxy check `Host` as well, e.g., one
without credentials on a private network or in a container.  List the names
that a reverse proxy in front of S3Proxy forwards, or `*` to allow every name.
