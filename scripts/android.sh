#!/usr/bin/env bash
# Android arm64, JDK 17+, build-tools 35, NDK r28. No Gradle, SFA or Go.
set -euo pipefail
sdk="${ANDROID_HOME:?ANDROID_HOME required}"
ndk="$sdk/ndk/28.2.13676358"
bt="$sdk/build-tools/35.0.0"
jar="$sdk/platforms/android-35/android.jar"
llvm="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
export ANDROID_NDK_HOME="$ndk"
export CC_aarch64_linux_android="$llvm/aarch64-linux-android26-clang"
export CXX_aarch64_linux_android="$llvm/aarch64-linux-android26-clang++"
export AR_aarch64_linux_android="$llvm/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="--cfg tokio_unstable -C link-arg=-Wl,-z,max-page-size=16384"
export CMAKE_TOOLCHAIN_FILE_aarch64_linux_android="$ndk/build/cmake/android.toolchain.cmake"
export ANDROID_ABI=arm64-v8a ANDROID_PLATFORM=android-26
cargo build -p sb-rust --locked --release --lib --target aarch64-linux-android
out="$PWD/target/apk"
mkdir -p "$out"/{lib/arm64-v8a,classes,dex,assets}
cp target/aarch64-linux-android/release/libsb_rust.so "$out/lib/arm64-v8a/"
"$llvm/llvm-readelf" -Ws "$out/lib/arm64-v8a/libsb_rust.so" > "$out/symbols"
for method in prepareCore runCore stopCore networkChanged; do grep -q "Java_net_sbx_rust_Vpn_$method" "$out/symbols"; done
(cd yacd && zip -q -r "$out/assets/yacd.zip" .)
javac --release 11 -encoding UTF-8 -classpath "$jar" -d "$out/classes" android/src/net/sbx/rust/*.java
"$bt/d8" --lib "$jar" --min-api 26 --output "$out/dex" "$out"/classes/net/sbx/rust/*.class
"$bt/aapt2" link -I "$jar" --manifest android/AndroidManifest.xml -A "$out/assets" \
  --version-code "$((521100+${GITHUB_RUN_NUMBER:-1}))" --version-name "5.2.0-rust-preview.2.1" -o "$out/unsigned.apk"
cp "$out/dex/classes.dex" "$out/"
(cd "$out" && zip -q -0 unsigned.apk classes.dex lib/arm64-v8a/libsb_rust.so)
"$bt/zipalign" -P 16 -f 4 "$out/unsigned.apk" "$out/aligned.apk"
