#!/usr/bin/env bash
# The everyday calls of the AWS SDK for JavaScript v3 against S3Proxy, with
# the SDK's defaults.  Its checksums differ from the other SDKs': it puts the
# CRC32 of an empty body in every PutObject URL it presigns, which S3 leaves
# unread and S3Proxy 4.3.0 refused.  See src/test/js/smoke.mjs.
#
# Usage: ./src/test/resources/run-js-sdk-tests.sh [s3proxy-<backend>.conf]
# Requires node and npm on PATH and a built jar (mvn package -DskipTests).
# The config defaults to s3proxy.conf, the transient store.  A filesystem
# store gets a directory of its own; any other backend has to be running.

set -o errexit
set -o nounset
set -o pipefail

S3PROXY_CONF=${1:-s3proxy.conf}
PORT=${S3PROXY_JS_PORT:-18083}
ENDPOINT="http://127.0.0.1:${PORT}"
S3PROXY_BIN="${PWD}/target/s3proxy"
JS_DIR="${PWD}/src/test/js"
WORK=$(mktemp -d)
LOG="${WORK}/s3proxy.log"

# HTTP on a port of our own, and a filesystem store in a directory of its own.
sed -e "s,^\(s3proxy.endpoint\)=.*,\1=${ENDPOINT}," \
    -e "s,^\(jclouds.filesystem.basedir\)=.*,\1=${WORK}/blobstore," \
    < "src/test/resources/${S3PROXY_CONF}" |
    grep -v '^s3proxy.secure-endpoint' > "${WORK}/s3proxy.conf"
mkdir "${WORK}/blobstore"
IDENTITY=$(sed -n 's,^s3proxy\.identity=,,p' "${WORK}/s3proxy.conf")
CREDENTIAL=$(sed -n 's,^s3proxy\.credential=,,p' "${WORK}/s3proxy.conf")

npm ci --prefix "${JS_DIR}" --no-audit --no-fund

java -jar "${S3PROXY_BIN}" --properties "${WORK}/s3proxy.conf" \
    > "${LOG}" 2>&1 &
S3PROXY_PID=$!

function finish {
    rc=$?
    if [ "${rc}" -ne 0 ]; then
        echo "===== s3proxy.log =====" >&2
        tail -100 "${LOG}" >&2
    fi
    kill "${S3PROXY_PID}" 2>/dev/null || true
    rm -rf "${WORK}"
}
trap finish EXIT

for i in $(seq 30); do
    if curl --silent --fail --output /dev/null "${ENDPOINT}/healthz"; then
        break
    fi
    if [ "${i}" -eq 30 ]; then
        echo "s3proxy did not start" >&2
        exit 1
    fi
    sleep 1
done

export S3_ENDPOINT="${ENDPOINT}"
export AWS_ACCESS_KEY_ID="${IDENTITY}"
export AWS_SECRET_ACCESS_KEY="${CREDENTIAL}"
export AWS_EC2_METADATA_DISABLED=true
export AWS_CONFIG_FILE=/dev/null
export AWS_SHARED_CREDENTIALS_FILE=/dev/null
unset AWS_SESSION_TOKEN AWS_PROFILE AWS_ENDPOINT_URL \
    AWS_REQUEST_CHECKSUM_CALCULATION AWS_RESPONSE_CHECKSUM_VALIDATION
node "${JS_DIR}/smoke.mjs"
