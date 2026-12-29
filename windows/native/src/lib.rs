mod dns;
use routeloom_core::{
    reconnect::{fresh_code, Cause},
    routes::PushedRoute,
    ProfileInfo,
};
use std::ffi::{c_char, CStr};

// Buffers are NUL-terminated UTF-8 owned by the Qt caller for one call.
unsafe fn input<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    CStr::from_ptr(ptr).to_str().ok()
}

#[no_mangle]
unsafe extern "C" fn profile_flags(ptr: *const c_char) -> i32 {
    let Some(text) = input(ptr) else { return -1 };
    let info = ProfileInfo::parse(text.trim_start_matches('\u{feff}'));
    info.tun as i32 | (info.user_pass as i32) << 1 | (info.challenge as i32) << 2
}

// -1 invalid key, -2 wait for a fresh time window. Never persist a code.
#[no_mangle]
unsafe extern "C" fn next_code(ptr: *const c_char, seconds: u64, last: i64) -> i32 {
    let Some(secret) = input(ptr) else { return -1 };
    let previous = if last < 0 {
        None
    } else {
        let Some(t) = (last as u64).checked_mul(30) else {
            return -1;
        };
        let Ok(code) = routeloom_core::otp(secret, t) else {
            return -1;
        };
        Some((last as u64, code))
    };
    match fresh_code(secret, seconds, &previous) {
        Ok(Some(code)) => code.parse().unwrap_or(-1),
        Ok(None) => -2,
        Err(_) => -1,
    }
}

#[no_mangle]
unsafe extern "C" fn event_kind(ptr: *const c_char) -> i32 {
    let mut cause = Cause::Unknown;
    cause.observe(input(ptr).unwrap_or_default());
    match cause {
        Cause::Auth => 1,
        Cause::Config => 2,
        Cause::Network => 3,
        Cause::Unknown => 0,
    }
}

#[no_mangle]
unsafe extern "C" fn route_prefix(ptr: *const c_char, network: *mut u32) -> i32 {
    let Some(r) = input(ptr)
        .and_then(PushedRoute::parse)
        .filter(|r| r.allowed())
    else {
        return -1;
    };
    if network.is_null() {
        return -1;
    }
    *network = r.net.into();
    r.prefix as i32
}
