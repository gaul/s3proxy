#!/usr/bin/env bash
# The everyday aws s3 commands against S3Proxy, with the stock AWS CLI: the
# high-level commands send requests no SDK test does on its own -- the
# CLI's copy reads the source's tags and metadata and names a tagging and an
# annotation directive -- and a new CLI release can start sending more, so
# this runs whatever CLI the machine has.  See issue #1279.
#
# Usage: ./src/test/resources/run-aws-cli-tests.sh [s3proxy-<backend>.conf]
# Requires the aws CLI on PATH and a built jar (mvn package -DskipTests).
# The config defaults to s3proxy.conf, the transient store.  A filesystem
# store gets a directory of its own; any other backend has to be running.

set -o errexit
set -o nounset
set -o pipefail

S3PROXY_CONF=${1:-s3proxy.conf}
PORT=${S3PROXY_CLI_PORT:-18082}
ENDPOINT="http://127.0.0.1:${PORT}"
S3PROXY_BIN="${PWD}/target/s3proxy"
WORK=$(mktemp -d)
LOG="${WORK}/s3proxy.log"
# Random, so that a shared backend never sees a name it already holds.
BUCKET="aws-cli-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"

# HTTP on a port of our own, and a filesystem store in a directory of its own.
sed -e "s,^\(s3proxy.endpoint\)=.*,\1=${ENDPOINT}," \
    -e "s,^\(jclouds.filesystem.basedir\)=.*,\1=${WORK}/blobstore," \
    < "src/test/resources/${S3PROXY_CONF}" |
    grep -v '^s3proxy.secure-endpoint' > "${WORK}/s3proxy.conf"
mkdir "${WORK}/blobstore"
IDENTITY=$(sed -n 's,^s3proxy\.identity=,,p' "${WORK}/s3proxy.conf")
CREDENTIAL=$(sed -n 's,^s3proxy\.credential=,,p' "${WORK}/s3proxy.conf")

java -jar "${S3PROXY_BIN}" --properties "${WORK}/s3proxy.conf" \
    > "${LOG}" 2>&1 &
S3PROXY_PID=$!

function finish {
    rc=$?
    # A backend outlives this script, so leave nothing in it.
    aws s3 rb --force "s3://${BUCKET}" > /dev/null 2>&1 || true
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

export AWS_ACCESS_KEY_ID="${IDENTITY}"
export AWS_SECRET_ACCESS_KEY="${CREDENTIAL}"
export AWS_DEFAULT_REGION=us-east-1
export AWS_EC2_METADATA_DISABLED=true
export AWS_CONFIG_FILE=/dev/null
export AWS_SHARED_CREDENTIALS_FILE=/dev/null
export AWS_ENDPOINT_URL="${ENDPOINT}"
unset AWS_SESSION_TOKEN AWS_PROFILE
aws --version

failures=0
function check {
    local what=$1; shift
    if "$@" > "${WORK}/out" 2>&1; then
        echo "ok      ${what}"
    else
        echo "FAILED  ${what}"; cat "${WORK}/out"
        failures=$((failures + 1))
    fi
}
# Succeeds when the object is gone: the CLI's 404 for head-object.
function absent {
    ! aws s3api head-object --bucket "${BUCKET}" --key "$1" \
        > /dev/null 2>&1
}
# The value of one field of head-object.
function head_field {
    aws s3api head-object --bucket "${BUCKET}" --key "$1" --query "$2" \
        --output text
}
function same_content {
    aws s3 cp "s3://${BUCKET}/$1" "${WORK}/back" > /dev/null &&
        cmp "$2" "${WORK}/back"
}

S3="s3://${BUCKET}"
# Under and over the CLI's multipart threshold, 8 MB, which is what sends
# a transfer through CreateMultipartUpload and UploadPart or UploadPartCopy.
head -c 1024 /dev/urandom > "${WORK}/small"
head -c $((10 * 1024 * 1024)) /dev/urandom > "${WORK}/large"

check "mb" aws s3 mb "${S3}"
check "ls buckets" bash -c "aws s3 ls | grep -q ' ${BUCKET}\$'"

for size in small large; do
    check "cp upload ${size}" aws s3 cp "${WORK}/${size}" "${S3}/${size}"
    check "cp download ${size}" same_content "${size}" "${WORK}/${size}"
    check "cp copy ${size}" aws s3 cp "${S3}/${size}" "${S3}/${size}-copy"
    check "cp copy ${size} content" same_content "${size}-copy" \
        "${WORK}/${size}"
    for props in none metadata-directive; do
        check "cp copy ${size} --copy-props ${props}" aws s3 cp \
            --copy-props "${props}" "${S3}/${size}" "${S3}/${size}-${props}"
    done
    check "mv ${size}" aws s3 mv "${S3}/${size}-copy" "${S3}/${size}-moved"
    check "mv ${size} content" same_content "${size}-moved" "${WORK}/${size}"
    check "mv ${size} removes the source" absent "${size}-copy"

    # The CLI carries metadata to a copy it makes in parts by reading the
    # source and naming it again, rather than leaving it to S3.
    check "cp upload ${size} with metadata" aws s3 cp \
        --content-type text/plain --metadata color=blue \
        "${WORK}/${size}" "${S3}/${size}-meta"
    check "cp copy ${size} keeps metadata" aws s3 cp \
        "${S3}/${size}-meta" "${S3}/${size}-meta-copy"
    check "cp copy ${size} keeps metadata: Content-Type" test \
        "$(head_field "${size}-meta-copy" ContentType)" = text/plain
    check "cp copy ${size} keeps metadata: user metadata" test \
        "$(head_field "${size}-meta-copy" Metadata.color)" = blue
done

check "get-object-tagging" test "$(aws s3api get-object-tagging \
    --bucket "${BUCKET}" --key small --query 'length(TagSet)')" = 0

# Tags, where the store keeps them: the CLI reads the source's and hands
# them to a copy it makes in parts in x-amz-tagging.  A store that keeps
# none refuses them, which is not a failure.
if aws s3api put-object-tagging --bucket "${BUCKET}" --key small \
        --tagging 'TagSet=[{Key=color,Value=blue}]' > "${WORK}/out" 2>&1; then
    for size in small large; do
        check "put-object ${size} with tags" aws s3api put-object \
            --bucket "${BUCKET}" --key "${size}-tagged" \
            --body "${WORK}/${size}" --tagging color=blue
        check "cp copy ${size} keeps tags" aws s3 cp \
            "${S3}/${size}-tagged" "${S3}/${size}-tagged-copy"
        check "cp copy ${size} keeps tags: tag set" test "$(aws s3api \
            get-object-tagging --bucket "${BUCKET}" \
            --key "${size}-tagged-copy" --query 'TagSet[0].Value' \
            --output text)" = blue
    done
elif grep -q NotImplemented "${WORK}/out"; then
    echo "skip    tags: the store keeps none"
else
    echo "FAILED  put-object-tagging"; cat "${WORK}/out"
    failures=$((failures + 1))
fi

check "cp upload from stdin" bash -c \
    "aws s3 cp - '${S3}/stdin' < '${WORK}/small'"
check "cp download to stdout" bash -c \
    "aws s3 cp '${S3}/stdin' - | cmp - '${WORK}/small'"

URL=$(aws s3 presign "${S3}/small" --expires-in 300)
check "presign" bash -c \
    "curl --silent --fail '${URL}' | cmp - '${WORK}/small'"

mkdir -p "${WORK}/tree/sub" "${WORK}/tree-back"
cp "${WORK}/small" "${WORK}/tree/one"
cp "${WORK}/small" "${WORK}/tree/sub/two"
cp "${WORK}/large" "${WORK}/tree/sub/three"
# sync uploads a file newer than the object, and LastModified has whole
# seconds, so a file written in the second of its upload would look newer.
find "${WORK}/tree" -type f -exec touch -d '2001-01-01' {} +
check "sync upload" aws s3 sync "${WORK}/tree" "${S3}/tree"
check "sync download" aws s3 sync "${S3}/tree" "${WORK}/tree-back"
check "sync round trip" diff -r "${WORK}/tree" "${WORK}/tree-back"
check "sync unchanged copies nothing" bash -c "test -z \"\$(aws s3 sync \
    '${WORK}/tree' '${S3}/tree')\""
rm "${WORK}/tree/sub/two"
check "sync --delete" aws s3 sync --delete "${WORK}/tree" "${S3}/tree"
check "sync --delete removes the object" absent tree/sub/two
check "cp --recursive copy" aws s3 cp --recursive "${S3}/tree" \
    "${S3}/tree-copy"
check "ls --recursive" test "$(aws s3 ls --recursive "${S3}/tree-copy/" |
    wc -l)" = 2

check "rm" aws s3 rm "${S3}/stdin"
check "rm removes the object" absent stdin
check "rm --recursive" aws s3 rm --recursive "${S3}"
check "rb" aws s3 rb "${S3}"

if [ "${failures}" -ne 0 ]; then
    echo "${failures} check(s) failed"
    exit 1
fi
echo "all checks passed"
