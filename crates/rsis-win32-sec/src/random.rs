//! Unified OS CSPRNG (`bcrypt!BCryptGenRandom` with `advapi32!SystemFunction036` fallback on
//! Windows, `/dev/urandom` on Unix).

/// Fills `buf` with cryptographically secure random bytes. Fails closed if the OS CSPRNG is
/// unavailable or returns an error.
pub fn fill_random_bytes(buf: &mut [u8]) -> Result<(), String> {
    if buf.is_empty() {
        return Ok(());
    }

    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use std::ptr::null_mut;
        use std::sync::atomic::{AtomicPtr, Ordering};

        use crate::sys_dll::get_system_proc;

        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        type BCryptGenRandomFn = unsafe extern "system" fn(*mut c_void, *mut u8, u32, u32) -> i32;
        type RtlGenRandomFn = unsafe extern "system" fn(*mut u8, u32) -> u8;

        static FN_BCRYPT: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
        static FN_RTLGEN: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

        let mut fp = FN_BCRYPT.load(Ordering::Acquire);
        if fp.is_null() {
            if let Some(p) = get_system_proc("BCRYPT", "BCryptGenRandom") {
                fp = p as *mut c_void;
                FN_BCRYPT.store(fp, Ordering::Release);
            }
        }
        if !fp.is_null() {
            let func: BCryptGenRandomFn = unsafe { std::mem::transmute(fp) };
            for chunk in buf.chunks_mut(0x7FFF_FFFF) {
                let st = unsafe {
                    func(
                        null_mut(),
                        chunk.as_mut_ptr(),
                        chunk.len() as u32,
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                    )
                };
                if st < 0 {
                    return Err(format!(
                        "BCryptGenRandom failed with NTSTATUS 0x{:08X}",
                        st as u32
                    ));
                }
            }
            return Ok(());
        }

        let mut rtl = FN_RTLGEN.load(Ordering::Acquire);
        if rtl.is_null() {
            if let Some(p) = get_system_proc("ADVAPI32", "SystemFunction036") {
                rtl = p as *mut c_void;
                FN_RTLGEN.store(rtl, Ordering::Release);
            }
        }
        if !rtl.is_null() {
            let func: RtlGenRandomFn = unsafe { std::mem::transmute(rtl) };
            for chunk in buf.chunks_mut(0x7FFF_FFFF) {
                let ok = unsafe { func(chunk.as_mut_ptr(), chunk.len() as u32) };
                if ok == 0 {
                    return Err("advapi32!SystemFunction036 (RtlGenRandom) failed".to_string());
                }
            }
            return Ok(());
        }

        Err("failed to load BCryptGenRandom or SystemFunction036 from System32".to_string())
    }

    #[cfg(not(windows))]
    {
        use std::io::Read;
        let mut f =
            std::fs::File::open("/dev/urandom").map_err(|e| format!("open /dev/urandom: {e}"))?;
        f.read_exact(buf)
            .map_err(|e| format!("read /dev/urandom: {e}"))?;
        Ok(())
    }
}

/// Generates a 32-byte cryptographically secure random seed.
pub fn generate_random_seed() -> Result<[u8; 32], String> {
    let mut seed = [0u8; 32];
    fill_random_bytes(&mut seed)?;
    Ok(seed)
}

/// Generates a cryptographically secure random `u64`, returning `None` if CSPRNG fails.
pub fn random_u64() -> Option<u64> {
    let mut bytes = [0u8; 8];
    fill_random_bytes(&mut bytes).ok()?;
    Some(u64::from_le_bytes(bytes))
}
