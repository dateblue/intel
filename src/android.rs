//! The framework owns the ParcelFileDescriptor until launch returns.
//! The device driver duplicates it before handing ownership to tun-rs.
use anyhow::{Result, ensure};
use jni_sys::{JNIEnv, jboolean, jbyteArray, jclass, jint};
use std::{path::Path, sync::Mutex};
use tokio_util::sync::CancellationToken;
static ACTIVE: Mutex<Option<CancellationToken>> = Mutex::new(None);
#[unsafe(no_mangle)]
pub extern "system" fn Java_net_sbx_rust_Vpn_prepareCore(_: *mut JNIEnv, _: jclass) -> jint {
    let mut slot = ACTIVE.lock().unwrap();
    if slot.is_some() {
        return -1;
    }
    *slot = Some(CancellationToken::new());
    0
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_net_sbx_rust_Vpn_stopCore(_: *mut JNIEnv, _: jclass) {
    if let Some(token) = ACTIVE.lock().unwrap().as_ref() {
        token.cancel()
    }
}
// Called on the service's worker thread, never on Android's main thread.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_net_sbx_rust_Vpn_runCore(
    env: *mut JNIEnv,
    _: jclass,
    fd: jint,
    data: jbyteArray,
    dir: jbyteArray,
    v6: jboolean,
) -> jint {
    let result = (|| -> Result<()> {
        let bytes = |a: jbyteArray| -> Result<Vec<u8>> {
            ensure!(!a.is_null(), "null array");
            // SAFETY: JNI owns both byte arrays for the duration of the call.
            // Read exactly the length reported by the VM into an owned buffer.
            unsafe {
                let t = &(**env).v1_2;
                let n = (t.GetArrayLength)(env, a);
                ensure!((1..=4194304).contains(&n), "invalid length");
                let mut b = vec![0u8; n as usize];
                (t.GetByteArrayRegion)(env, a, 0, n, b.as_mut_ptr().cast());
                ensure!(
                    (t.ExceptionCheck)(env) == jni_sys::JNI_FALSE,
                    "byte array exception"
                );
                Ok(b)
            }
        };
        let stop = ACTIVE
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| anyhow::anyhow!("not prepared"))?;
        let path = String::from_utf8(bytes(dir)?)?;
        let cfg = bytes(data)?;
        if !stop.is_cancelled() {
            crate::launch(
                &cfg,
                Path::new(&path),
                Some(fd),
                v6 != jni_sys::JNI_FALSE,
                false,
                stop,
            )?;
        }
        Ok(())
    })();
    ACTIVE.lock().unwrap().take();
    if result.is_ok() { 0 } else { -1 }
}

// The Android TUN is intentionally dual stack. Only the physical network
// callback is allowed to change the resolver's native address families.
static NETWORK: std::sync::LazyLock<tokio::sync::watch::Sender<u8>> =
    std::sync::LazyLock::new(|| tokio::sync::watch::channel(0).0);
pub fn network_events() -> tokio::sync::watch::Receiver<u8> {
    NETWORK.subscribe()
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_net_sbx_rust_Vpn_networkChanged(_: *mut JNIEnv, _: jclass, mask: jint) {
    if (0..=3).contains(&mask) {
        NETWORK.send_replace(mask as u8);
    }
}
