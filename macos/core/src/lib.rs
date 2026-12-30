pub mod reconnect;
pub mod routes;
use anyhow::{ensure, Context, Result};
use ring::hmac;

pub fn otp(secret: &str, t: u64) -> Result<String> {
    let mut data = vec![];
    let (mut acc, mut n) = (0u32, 0);
    for c in secret
        .trim()
        .trim_end_matches('=')
        .to_ascii_uppercase()
        .bytes()
    {
        let v = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
            .iter()
            .position(|x| *x == c)
            .context("Base32 格式错误")?;
        acc = acc << 5 | v as u32;
        n += 5;
        if n >= 8 {
            n -= 8;
            data.push((acc >> n) as u8)
        }
    }
    ensure!(!data.is_empty(), "密钥为空");
    let h = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &data),
        &(t / 30).to_be_bytes(),
    );
    let h = h.as_ref();
    let i = (h[19] & 15) as usize;
    Ok(format!(
        "{:06}",
        (u32::from_be_bytes(h[i..i + 4].try_into()?) & 0x7fffffff) % 1000000
    ))
}
#[test]
fn vector() {
    assert_eq!(
        otp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59).unwrap(),
        "287082"
    );
}

#[derive(Debug, Default, PartialEq)]
pub struct ProfileInfo {
    pub tun: bool,
    pub challenge: bool,
    pub user_pass: bool,
}

impl ProfileInfo {
    pub fn parse(contents: &str) -> Self {
        let mut info = Self::default();
        let mut device = None;
        for line in contents.lines() {
            let mut words = line.split_whitespace();
            match words.next() {
                Some("dev") if device.is_none() => device = words.next(),
                Some("auth-user-pass") => info.user_pass = true,
                Some("static-challenge") => info.challenge = true,
                _ => {}
            }
        }
        info.tun = device == Some("tun");
        info
    }
}

#[test]
fn profile_directives() {
    let info = ProfileInfo::parse("dev tun\r\nauth-user-pass\r\n static-challenge OTP 0");
    assert!(info.tun && info.user_pass && info.challenge);
    assert_eq!(
        ProfileInfo::parse("dev tap\n# auth-user-pass\n; static-challenge"),
        ProfileInfo::default()
    );
}

#[test]
fn preserves_macos_profile_detection() {
    for text in [
        "\u{feff}dev tun\n# auth-user-pass",
        "dev tap\ndev tun\n; static-challenge",
        "dev\n dev tun\r\nauth-user-pass credentials.txt",
        "static-challenge OTP 0\n auth-user-pass\n dev tun",
        "dev tun0\n# static-challenge",
        "",
    ] {
        let device = text.lines().find_map(|line| {
            let mut words = line.split_whitespace();
            if words.next() == Some("dev") {
                words.next()
            } else {
                None
            }
        });
        let has = |key| {
            text.lines()
                .any(|line| line.split_whitespace().next() == Some(key))
        };
        assert_eq!(
            ProfileInfo::parse(text),
            ProfileInfo {
                tun: device == Some("tun"),
                challenge: has("static-challenge"),
                user_pass: has("auth-user-pass"),
            }
        );
    }
}
