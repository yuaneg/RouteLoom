use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Endpoint {
    pub(super) port: u16,
    pub(super) server: Ip,
    pub(super) tunnel: u32,
}

impl Endpoint {
    pub(super) fn binding(self) -> u32 {
        #[cfg(test)]
        if self.tunnel == u32::MAX {
            return index("lo0");
        }
        self.tunnel
    }
    pub(super) fn current(self) -> bool {
        #[cfg(test)]
        if self.tunnel == u32::MAX {
            return true;
        }
        guard::is_tun(self.tunnel)
    }

    #[cfg(test)]
    pub(super) fn mock(port: u16) -> Self {
        Self {
            port,
            server: Ip::LOCALHOST,
            tunnel: u32::MAX,
        }
    }
}

// Coalesce repeated questions without reusing a completed answer. In
// particular, if the external resolver asks the system resolver for the same question, it
// must not start another round trip to itself. Waits have a fixed deadline.
type Key = (hickory_proto::rr::Name, hickory_proto::rr::RecordType, bool);
#[derive(Default)]
pub(super) struct Pending(Mutex<BTreeMap<Key, Arc<Flight>>>);
struct Flight {
    wire: Vec<u8>,
    result: Mutex<Option<Option<Vec<u8>>>>,
    ready: Condvar,
}

impl Pending {
    pub(super) fn lookup(&self, q: &Query<'_>, endpoint: Endpoint) -> Option<Answer> {
        let question = &q.message.queries[0];
        let key = (question.name().to_lowercase(), question.query_type(), q.tcp);
        let mut pending = self.0.lock().unwrap();
        if let Some(existing) = pending.get(&key).cloned() {
            drop(pending);
            // Do not replay another client's flags, EDNS options or case.
            if existing.wire != q.raw[2..] {
                return None;
            }
            let (response, _) = existing
                .ready
                .wait_timeout_while(existing.result.lock().unwrap(), LIMIT, |r| r.is_none())
                .unwrap();
            let mut bytes = response.as_ref()?.clone()?;
            bytes[..2].copy_from_slice(&q.raw[..2]);
            let m = Message::from_vec(&bytes).ok()?;
            return Some((bytes, m));
        }
        let flight = Arc::new(Flight {
            wire: q.raw[2..].to_vec(),
            result: Mutex::new(None),
            ready: Condvar::new(),
        });
        pending.insert(key.clone(), flight.clone());
        drop(pending);
        let response = exchange(
            (endpoint.server, endpoint.port).into(),
            endpoint.binding(),
            q.raw,
            q.message,
            q.tcp,
            LIMIT,
        )
        .ok()
        .filter(|(_, m)| {
            matches!(
                m.metadata.response_code,
                ResponseCode::NoError | ResponseCode::NXDomain
            )
        });
        *flight.result.lock().unwrap() = Some(response.as_ref().map(|a| a.0.clone()));
        flight.ready.notify_all();
        self.0.lock().unwrap().remove(&key);
        response
    }
}
