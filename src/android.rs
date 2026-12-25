//! The framework owns the ParcelFileDescriptor until launch returns.
//! The device driver duplicates it before handing ownership to tun-rs.
use anyhow::{Result, ensure};
#[cfg(target_os = "android")]
use clash_lib::ANDROID_ACTIVATED;
use jni_sys::{JNIEnv, jboolean, jbyteArray, jclass, jint};
use std::{path::Path, sync::Mutex};
use tokio_util::sync::CancellationToken;
#[cfg(all(test, not(target_os = "android")))]
static ANDROID_ACTIVATED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

static ACTIVE: Mutex<Option<CancellationToken>> = Mutex::new(None);
#[unsafe(no_mangle)]
pub extern "system" fn Java_net_sbx_rust_Vpn_prepareCore(_: *mut JNIEnv, _: jclass) -> jint {
    let mut slot = ACTIVE.lock().unwrap();
    if slot.is_some() {
        return -1;
    }
    ANDROID_ACTIVATED.store(false, std::sync::atomic::Ordering::Release);
    #[cfg(target_os="android")]
    clash_lib::sb_dns::advance_link();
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
        let stop = ACTIVE
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| anyhow::anyhow!("not prepared"))?;
        let path = String::from_utf8(unsafe { copy_bytes(env, dir) }?)?;
        let cfg = unsafe { copy_bytes(env, data) }?;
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
    ANDROID_ACTIVATED.store(false, std::sync::atomic::Ordering::Release);
    ACTIVE.lock().unwrap().take();
    match result {
        Ok(()) => 0,
        Err(e) if format!("{e:#}").contains("SRS initialization failed") => -2,
        Err(_) => -1,
    }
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
        // Invalidate display samples and cached QUIC dials before Java
        // publishes the new link, even while the DNS worker is busy.
        #[cfg(target_os="android")]
        clash_lib::sb_dns::advance_link();
        NETWORK.send_replace(mask as u8);
    }
}

#[cfg(target_os="android")]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_net_sbx_rust_Vpn_panelStatus(
    env:*mut JNIEnv, _:jclass,
) -> jni_sys::jstring {
    unsafe { ui_string(env, &clash_lib::sb_dns::panel_status()) }
}

#[cfg(target_os="android")]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_net_sbx_rust_Vpn_hotspotStats(
    env: *mut JNIEnv, _: jclass, reset: jboolean,
) -> jni_sys::jstring {
    let Some(text) = clash_lib::hotspot::snapshot(reset == jni_sys::JNI_TRUE) else {
        return std::ptr::null_mut();
    };
    unsafe { ui_string(env, &text) }
}

#[cfg(target_os="android")]
unsafe fn ui_string(env: *mut JNIEnv, peer: &str) -> jni_sys::jstring {
    if env.is_null() || peer.is_empty() {return std::ptr::null_mut();}
    let data:Vec<u16>=peer.encode_utf16().collect();
    // SAFETY: Called by the JVM on the invoking thread. NewString copies
    // the bounded UTF-16 buffer before returning a local reference.
    unsafe { ((**env).v1_2.NewString)(env, data.as_ptr(), data.len() as jint) }
}

// Private JNI channel. Ordinary JSON cannot open a LAN listener.
#[cfg(target_os="android")]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_net_sbx_rust_Vpn_updateHotspot(
    env: *mut JNIEnv, _: jclass, data: jbyteArray,
) -> jint {
    let value = unsafe { copy_bytes(env, data) }.ok();
    let cmd = value.as_deref().filter(|b| b.len() <= 640)
        .and_then(|b| std::str::from_utf8(b).ok()).unwrap_or("-");
    clash_lib::hotspot::configure(cmd)
}

unsafe fn copy_bytes(env: *mut JNIEnv, data: jbyteArray) -> Result<Vec<u8>> {
    ensure!(!data.is_null() && !env.is_null(), "missing data");
    // The caller owns the Java references for this native call.
    unsafe {
        let t = &(**env).v1_2;
        let n = (t.GetArrayLength)(env, data);
        ensure!((1..=4_194_304).contains(&n), "invalid size");
        let mut buf = vec![0u8; n as usize];
        (t.GetByteArrayRegion)(env, data, 0, n, buf.as_mut_ptr().cast());
        ensure!(
            (t.ExceptionCheck)(env) == jni_sys::JNI_FALSE,
            "JNI copy failed"
        );
        Ok(buf)
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_net_sbx_rust_Vpn_coreReady(_: *mut JNIEnv, _: jclass) -> jboolean {
    if ANDROID_ACTIVATED.load(std::sync::atomic::Ordering::Acquire) {
        jni_sys::JNI_TRUE
    } else {
        jni_sys::JNI_FALSE
    }
}

// Validate the Android branch before replacing the previous profile. A sentinel fd is
// passed only to the non-activating parser. No TUN, listeners or remote downloads.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_net_sbx_rust_Vpn_checkCore(
    env: *mut JNIEnv,
    _: jclass,
    data: jbyteArray,
    dir: jbyteArray,
    v6: jboolean,
) -> jint {
    let check = (|| -> Result<()> {
        let cfg = unsafe { copy_bytes(env, data) }?;
        let path = String::from_utf8(unsafe { copy_bytes(env, dir) }?)?;
        crate::launch(
            &cfg,
            Path::new(&path),
            Some(42),
            v6 != jni_sys::JNI_FALSE,
            true,
            CancellationToken::new(),
        )
    })();
    if check.is_ok() { 0 } else { -1 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr::null_mut;

    #[test]
    fn failed_start_releases_slot_and_resets_readiness() {
        let env = null_mut();
        let cls = null_mut();
        assert_eq!(Java_net_sbx_rust_Vpn_prepareCore(env, cls), 0);
        assert_eq!(Java_net_sbx_rust_Vpn_prepareCore(env, cls), -1);
        assert_eq!(
            Java_net_sbx_rust_Vpn_coreReady(env, cls),
            jni_sys::JNI_FALSE
        );
        let token = ACTIVE.lock().unwrap().clone().unwrap();
        Java_net_sbx_rust_Vpn_stopCore(env, cls);
        assert!(token.is_cancelled());
        ANDROID_ACTIVATED.store(true, std::sync::atomic::Ordering::Release);
        assert_eq!(Java_net_sbx_rust_Vpn_coreReady(env, cls), jni_sys::JNI_TRUE);
        // Null inputs are rejected before any JNI table is dereferenced.
        let result = unsafe {
            Java_net_sbx_rust_Vpn_runCore(env, cls, -1, null_mut(), null_mut(), jni_sys::JNI_FALSE)
        };
        assert_eq!(result, -1);
        assert!(ACTIVE.lock().unwrap().is_none());
        assert_eq!(
            Java_net_sbx_rust_Vpn_coreReady(env, cls),
            jni_sys::JNI_FALSE
        );
        let result = unsafe {
            Java_net_sbx_rust_Vpn_checkCore(env, cls, null_mut(), null_mut(), jni_sys::JNI_TRUE)
        };
        assert_eq!(result, -1);
    }

    #[test]
    fn uplink_accepts_only_valid_family_masks() {
        let mut events = network_events();
        for mask in [1, 3, 2, 0] {
            Java_net_sbx_rust_Vpn_networkChanged(null_mut(), null_mut(), mask);
            assert_eq!(*events.borrow_and_update(), mask as u8);
        }
        for mask in [-1, 4, 256] {
            Java_net_sbx_rust_Vpn_networkChanged(null_mut(), null_mut(), mask);
        }
        assert!(!events.has_changed().unwrap());
    }
}
