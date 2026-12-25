#!/usr/bin/env bash
# Android arm64, JDK 17+, build-tools 35, NDK r28. No Gradle, SFA or Go.
set -euo pipefail
# One source for Android settings and the app's heading. Keep the original
# package and signing identity. New codes exceed the old 524xxx series.
version=$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml","rb"))["package"]["version"])')
IFS=. read -r major minor patch <<< "$version"
display="R$major.$minor"
if [[ $patch != 0 ]]; then display+=".$patch"; fi
if [[ $display == R2.6.3 ]]; then display+="-fix2"; fi
run=${GITHUB_RUN_NUMBER:-1}
[[ $run =~ ^[1-9][0-9]{0,7}$ ]]
code=$((1000000 + run))
sdk="${ANDROID_HOME:?ANDROID_HOME required}"
ndk="$sdk/ndk/28.2.13676358"
bt="$sdk/build-tools/35.0.0"
jar="$sdk/platforms/android-36/android.jar"
llvm="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
export ANDROID_NDK_HOME="$ndk"
export CC_aarch64_linux_android="$llvm/aarch64-linux-android26-clang"
export CXX_aarch64_linux_android="$llvm/aarch64-linux-android26-clang++"
export AR_aarch64_linux_android="$llvm/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="--cfg tokio_unstable -C link-arg=-Wl,-z,max-page-size=16384"
export CMAKE_TOOLCHAIN_FILE_aarch64_linux_android="$ndk/build/cmake/android.toolchain.cmake"
export ANDROID_ABI=arm64-v8a ANDROID_PLATFORM=android-26
mkdir -p "$PWD/target"
# Use fresh resource and DEX inputs. Yacd is already bundled in libsb_rust.so.
out=$(mktemp -d "$PWD/target/apk-r26-XXXXXXXX")
trap 'rm -rf -- "$out"' EXIT
mkdir -p "$out"/{lib/arm64-v8a,classes,dex,gen,test}
src=android/src/net/sbx/rust
javac --release 11 -encoding UTF-8 -d "$out/test" "$src/LinkFamily.java" "$src/AppPolicy.java" "$src/VpnSession.java" "$src/HotspotPolicy.java" "$src/HotspotProbe.java" android/test/net/sbx/rust/*.java
java -cp "$out/test" net.sbx.rust.LinkFamilyTest
java -cp "$out/test" net.sbx.rust.AppPolicyTest
java -cp "$out/test" net.sbx.rust.VpnSessionTest
java -cp "$out/test" net.sbx.rust.HotspotPolicyTest
"$bt/aapt2" compile --dir android/res -o "$out/res.zip"
"$bt/aapt2" link -I "$jar" --manifest android/AndroidManifest.xml \
  --version-code "$code" --version-name "$display" \
  --java "$out/gen" -o "$out/unsigned.apk" "$out/res.zip"
"$bt/aapt2" dump badging "$out/unsigned.apk" > "$out/badging.txt"
grep -Fq "package: name='net.sbx.rust' versionCode='$code' versionName='$display'" "$out/badging.txt"
grep -q "^application-label:'sb-rust'" "$out/badging.txt"
grep -Eq "^launchable-activity: name='net.sbx.rust.Main'.*label='sb-rust'.*icon='res/" "$out/badging.txt"
javac --release 11 -encoding UTF-8 -classpath "$jar" -d "$out/classes" "$out"/gen/net/sbx/rust/*.java "$src"/*.java
"$bt/d8" --lib "$jar" --min-api 26 --output "$out/dex" "$out"/classes/net/sbx/rust/*.class
cargo build -p sb-rust --locked --release --lib --target aarch64-linux-android
cp target/aarch64-linux-android/release/libsb_rust.so "$out/lib/arm64-v8a/"
"$llvm/llvm-readelf" -Ws "$out/lib/arm64-v8a/libsb_rust.so" > "$out/symbols"
for method in prepareCore runCore stopCore networkChanged panelStatus coreReady checkCore updateHotspot; do grep -q "Java_net_sbx_rust_Vpn_$method" "$out/symbols"; done
cp "$out/dex/classes.dex" "$out/"
(cd "$out" && zip -q -0 unsigned.apk classes.dex lib/arm64-v8a/libsb_rust.so)
"$bt/zipalign" -P 16 -f 4 "$out/unsigned.apk" "$out/aligned.apk"
mkdir -p "$PWD/target/apk"
mv -f "$out/aligned.apk" "$PWD/target/apk/aligned.apk"
