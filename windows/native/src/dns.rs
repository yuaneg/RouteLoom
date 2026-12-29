//! Wire validation for the Qt loopback forwarder. Only addresses reached from
//! the original question via its CNAME chain can influence a routing decision.
use hickory_proto::{
    op::{Message, MessageType, OpCode, ResponseCode},
    rr::{DNSClass, RData, RecordType},
};

#[repr(C)]
struct Packet {
    name: [u8; 256],
    addresses: [u32; 16],
    count: u32,
    ttl: u32,
    kind: u16,
    code: u16,
    truncated: u8,
    positive: u8,
}

fn inspect(raw: &[u8], question: Option<&[u8]>) -> Option<Packet> {
    let msg = Message::from_vec(raw).ok()?;
    if msg.metadata.op_code != OpCode::Query
        || msg.queries.len() != 1
        || msg.queries[0].query_class() != DNSClass::IN
        || msg.signature.is_some()
    {
        return None;
    }
    if let Some(sent) = question {
        let request = Message::from_vec(sent).ok()?;
        if msg.metadata.message_type != MessageType::Response
            || msg.metadata.id != request.metadata.id
            || msg.queries != request.queries
        {
            return None;
        }
    } else if msg.metadata.message_type != MessageType::Query || !msg.answers.is_empty() {
        return None;
    }
    let q = &msg.queries[0];
    let host = q
        .name()
        .to_ascii()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let mut out = Packet {
        name: [0; 256],
        addresses: [0; 16],
        count: 0,
        ttl: msg
            .answers
            .iter()
            .map(|r| r.ttl)
            .min()
            .unwrap_or(0)
            .min(300),
        kind: q.query_type().into(),
        code: msg.metadata.response_code.into(),
        truncated: msg.metadata.truncation.into(),
        positive: 0,
    };
    if host.len() >= out.name.len() || host.contains('\0') {
        return None;
    }
    out.name[..host.len()].copy_from_slice(host.as_bytes());
    if msg.metadata.response_code != ResponseCode::NoError || msg.metadata.truncation {
        return Some(out);
    }
    if q.query_type() != RecordType::A {
        out.positive = (!msg.answers.is_empty()).into();
        return Some(out);
    }
    let mut name = q.name();
    for _ in 0..16 {
        let next = msg.answers.iter().find_map(|r| match &r.data {
            RData::CNAME(c) if r.dns_class == DNSClass::IN && &r.name == name => Some(&c.0),
            _ => None,
        });
        match next {
            Some(alias) => name = alias,
            None => break,
        }
    }
    for record in &msg.answers {
        if record.dns_class != DNSClass::IN || &record.name != name {
            continue;
        }
        if let RData::A(a) = &record.data {
            out.addresses[out.count as usize] = a.0.into();
            out.count += 1;
            out.positive = 1;
            if out.count as usize == out.addresses.len() {
                break;
            }
        }
    }
    Some(out)
}

// The input spans point at live Qt byte arrays for the duration of this call.
// A null question pointer selects query mode. No address escapes to Rust state.
#[no_mangle]
unsafe extern "C" fn rl_dns_packet(
    data: *const u8,
    len: usize,
    sent: *const u8,
    sent_len: usize,
    out: *mut Packet,
) -> bool {
    if data.is_null() || out.is_null() || !(12..=65535).contains(&len) || sent_len > 65535 {
        return false;
    }
    let raw = std::slice::from_raw_parts(data, len);
    let request = (!sent.is_null()).then(|| std::slice::from_raw_parts(sent, sent_len));
    let Some(value) = inspect(raw, request) else {
        return false;
    };
    out.write(value);
    true
}

// Preserve the exact question in a negative response. In particular, stub
// resolvers must be able to associate a private-domain timeout with its query.
#[no_mangle]
unsafe extern "C" fn rl_dns_failure(
    raw: *const u8,
    size: usize,
    buf: *mut u8,
    capacity: usize,
) -> usize {
    if raw.is_null() || buf.is_null() || !(12..=65535).contains(&size) {
        return 0;
    }
    let Ok(query) = Message::from_vec(std::slice::from_raw_parts(raw, size)) else {
        return 0;
    };
    let mut msg = Message::error_msg(query.metadata.id, OpCode::Query, ResponseCode::ServFail);
    msg.queries = query.queries;
    msg.metadata.recursion_desired = query.metadata.recursion_desired;
    msg.metadata.recursion_available = true;
    let Ok(bytes) = msg.to_vec() else {
        return 0;
    };
    if bytes.len() > capacity {
        return 0;
    }
    std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, bytes.len());
    bytes.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_exact_matches_and_cname_targets_count() {
        let query = b"\x01\x27\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03dev\x07example\x00\x00\x01\x00\x01";
        let mut reply = query.to_vec();
        reply[2] = 0x81;
        reply[7] = 3;
        reply.extend(b"\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x78\x00\x06\x03srv\xc0\x10");
        for host in [b"abc", b"srv"] {
            reply.push(3);
            reply.extend(host);
            reply.extend(b"\xc0\x10\x00\x01\x00\x01\x00\x00\x00\x1e\x00\x04\x0a\x01\x02\x03");
        }
        let p = inspect(&reply, Some(query)).unwrap();
        assert_eq!(p.count, 1);
        assert_eq!(p.ttl, 30);
        assert_eq!(p.addresses[0], 0x0a010203);
        assert!(inspect(&reply, None).is_none());
        reply[0] += 1;
        assert!(inspect(&reply, Some(query)).is_none());
        reply[0] -= 1;
        reply[13] = b'x';
        assert!(inspect(&reply, Some(query)).is_none());
        assert!(inspect(&query[..11], None).is_none());
    }
}
