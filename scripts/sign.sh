#!/usr/bin/env bash
set -euo pipefail
umask 077
: "${KEY_B64:?missing ANDROID_KEYSTORE_BASE64}" "${KEY_ALIAS:?missing ANDROID_KEY_ALIAS}" "${STORE_PASS:?missing ANDROID_KEYSTORE_PASSWORD}" "${KEY_PASS:?missing ANDROID_KEY_PASSWORD}"
key=$(mktemp)
trap 'rm -f "$key"' EXIT
printf '%s' "$KEY_B64" | base64 --decode >"$key"
unset KEY_B64
expected=$(keytool -exportcert -keystore "$key" -storepass:env STORE_PASS -alias "$KEY_ALIAS" | sha256sum | cut -d' ' -f1)
if [[ -n "${PIN:-}" ]]; then
  pin=$(printf '%s' "$PIN"|tr -d '[:space:]:' |tr 'A-F' 'a-f')
  [[ "$expected" == "$pin" ]] || { echo 'Signing certificate mismatch';exit 1; }
fi
signer="$ANDROID_HOME/build-tools/35.0.0/apksigner"
mkdir -p dist
apk=dist/sb-rust-android-arm64.apk
"$signer" sign --ks "$key" --ks-key-alias "$KEY_ALIAS" --ks-pass env:STORE_PASS --key-pass env:KEY_PASS --out "$apk" target/apk/aligned.apk
actual=$("$signer" verify --print-certs "$apk"|awk '/Signer #1 certificate SHA-256 digest:/{print $NF}'|tr 'A-F' 'a-f')
[[ "$expected" == "$actual" ]] || { echo 'APK signature verification failed';exit 1; }
echo "APK certificate SHA-256 $actual"
(cd dist && sha256sum *.apk > SHA256SUMS)
