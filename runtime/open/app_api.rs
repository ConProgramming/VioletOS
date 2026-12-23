//! A bounded, process-scoped mailbox for app-advertised operations. The
//! Runtime authenticates the peer and routes opaque payloads. Apps define
//! their own methods, data and effects; no UI state is interpreted here.
use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec::Vec,
};

const MAX_ENDPOINTS: usize = 32;
const MAX_METHODS: usize = 16;
const MAX_PAYLOAD_HEX: usize = 2048;
/// Leaves room for the longest PID, method and command in a 484-byte VSHM slot.
const MAX_PREVIEW_PAYLOAD_HEX: usize = 416;
const TIMEOUT_NS: u64 = 10_000_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Caller {
    Agent(u32),
    Preview(u32),
}

struct Request {
    id: u64,
    caller: Caller,
    target: u32,
    method: String,
    payload: String,
    expires: u64,
    delivered: bool,
    reply: Option<String>,
}

#[derive(Default)]
pub struct Api {
    endpoints: BTreeMap<u32, Vec<String>>,
    request: Option<Request>,
    next: u64,
}

fn method_valid(method: &str) -> bool {
    !method.is_empty()
        && method.len() <= 32
        && method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
fn payload_valid(payload: &str) -> bool {
    payload == "-"
        || (!payload.is_empty()
            && payload.len() <= MAX_PAYLOAD_HEX
            && payload.len() % 2 == 0
            && payload.bytes().all(|b| b.is_ascii_hexdigit()))
}
fn err(reason: &str) -> String {
    format!("error {reason}\n")
}

impl Api {
    pub fn expose(&mut self, pid: u32, methods: &[&str]) -> String {
        if methods.is_empty()
            || methods.len() > MAX_METHODS
            || methods
                .iter()
                .enumerate()
                .any(|(i, m)| !method_valid(m) || methods[..i].contains(m))
        {
            return err("invalid_methods");
        }
        if !self.endpoints.contains_key(&pid) && self.endpoints.len() == MAX_ENDPOINTS {
            return err("busy");
        }
        self.remove(pid);
        self.endpoints
            .insert(pid, methods.iter().map(|m| m.to_string()).collect());
        "ok\n".into()
    }
    pub fn remove(&mut self, pid: u32) {
        self.endpoints.remove(&pid);
        if self
            .request
            .as_ref()
            .is_some_and(|r| r.target == pid || r.caller == Caller::Agent(pid))
        {
            self.request = None;
        }
    }
    pub fn cancel_current(&mut self) {
        self.request = None;
    }
    pub fn active(&self) -> bool {
        self.request.is_some()
    }
    pub fn retain_preview_session(&mut self, session: Option<u32>) {
        if self
            .request
            .as_ref()
            .is_some_and(|r| matches!(r.caller, Caller::Preview(id) if Some(id) != session))
        {
            self.request = None;
        }
    }
    pub fn revoke_agent(&mut self) {
        if self
            .request
            .as_ref()
            .is_some_and(|r| matches!(r.caller, Caller::Agent(_)))
        {
            self.request = None;
        }
    }
    pub fn observe(&mut self, front: Option<u32>, now: u64) {
        if self
            .request
            .as_ref()
            .is_some_and(|r| Some(r.target) != front || now >= r.expires)
        {
            self.request = None;
        }
    }
    pub fn discover(&self, front: Option<(u32, &str)>) -> String {
        let Some((pid, owner)) = front else {
            return err("unavailable");
        };
        let Some(methods) = self.endpoints.get(&pid) else {
            return err("unsupported");
        };
        format!("ok {pid} {owner} {}\n", methods.join(" "))
    }
    pub fn call(
        &mut self,
        caller: Caller,
        front: Option<u32>,
        target: u32,
        method: &str,
        payload: &str,
        now: u64,
    ) -> Result<u64, &'static str> {
        self.observe(front, now);
        if front != Some(target) {
            return Err("wrong_app");
        }
        if matches!(caller, Caller::Preview(_)) && payload.len() > MAX_PREVIEW_PAYLOAD_HEX {
            return Err("payload_too_large");
        }
        if !payload_valid(payload) || !method_valid(method) {
            return Err("invalid_request");
        }
        if !self
            .endpoints
            .get(&target)
            .is_some_and(|methods| methods.iter().any(|m| m == method))
        {
            return Err("unsupported_method");
        }
        if self.request.is_some() {
            return Err("busy");
        }
        self.next = self.next.checked_add(1).ok_or("unavailable")?;
        self.request = Some(Request {
            id: self.next,
            caller,
            target,
            method: method.into(),
            payload: payload.into(),
            expires: now.saturating_add(TIMEOUT_NS),
            delivered: false,
            reply: None,
        });
        Ok(self.next)
    }
    pub fn take(&mut self, pid: u32) -> String {
        let Some(r) = self
            .request
            .as_mut()
            .filter(|r| r.target == pid && !r.delivered)
        else {
            return "empty\n".into();
        };
        r.delivered = true;
        format!("ok {} {} {}\n", r.id, r.method, r.payload)
    }
    pub fn reply(&mut self, pid: u32, id: u64, payload: &str) -> String {
        if !payload_valid(payload) {
            return err("invalid_payload");
        }
        let Some(r) = self
            .request
            .as_mut()
            .filter(|r| r.target == pid && r.id == id && r.delivered && r.reply.is_none())
        else {
            return err("no_request");
        };
        r.reply = Some(payload.into());
        "ok\n".into()
    }
    pub fn result(&mut self, caller: Caller, id: u64) -> String {
        let Some(r) = self
            .request
            .as_ref()
            .filter(|r| r.caller == caller && r.id == id)
        else {
            return err("no_request");
        };
        if r.reply.is_none() {
            return "pending\n".into();
        }
        let r = self.request.take().unwrap();
        format!("ok {}\n", r.reply.unwrap())
    }
    pub fn cancel(&mut self, caller: Caller, id: u64) -> String {
        if self
            .request
            .as_ref()
            .is_some_and(|r| r.caller == caller && r.id == id)
        {
            self.request = None;
            return "ok\n".into();
        }
        err("no_request")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn advertises_and_calls_only_the_named_live_process() {
        let mut api = Api::default();
        assert_eq!(api.expose(7, &["read", "calculate"]), "ok\n");
        assert_eq!(
            api.discover(Some((7, "calculator"))),
            "ok 7 calculator read calculate\n"
        );
        assert_eq!(
            api.call(Caller::Preview(1), Some(8), 7, "read", "-", 1),
            Err("wrong_app")
        );
        assert_eq!(
            api.call(Caller::Preview(1), Some(7), 7, "unknown", "-", 1),
            Err("unsupported_method")
        );
        assert_eq!(
            api.call(Caller::Preview(1), Some(7), 7, "read", "00\n", 1),
            Err("invalid_request")
        );
        let owner = Caller::Agent(99);
        let id = api.call(owner, Some(7), 7, "calculate", "3132", 1).unwrap();
        assert_eq!(api.take(8), "empty\n");
        assert_eq!(api.reply(7, id, "33"), "error no_request\n");
        assert_eq!(api.take(7), format!("ok {id} calculate 3132\n"));
        assert_eq!(api.take(7), "empty\n");
        assert_eq!(api.result(Caller::Preview(1), id), "error no_request\n");
        assert_eq!(api.reply(7, id, "33"), "ok\n");
        assert_eq!(api.result(owner, id), "ok 33\n");
        assert_eq!(api.result(owner, id), "error no_request\n");
    }
    #[test]
    fn disconnect_and_cancel_are_owner_scoped() {
        let mut api = Api::default();
        api.expose(7, &["read"]);
        let owner = Caller::Agent(9);
        let id = api.call(owner, Some(7), 7, "read", "-", 1).unwrap();
        assert_eq!(api.cancel(Caller::Preview(1), id), "error no_request\n");
        api.revoke_agent();
        assert_eq!(api.take(7), "empty\n");
        let id = api
            .call(Caller::Preview(1), Some(7), 7, "read", "-", 2)
            .unwrap();
        api.revoke_agent();
        assert_eq!(api.take(7), format!("ok {id} read -\n"));
        assert_eq!(api.cancel(Caller::Preview(1), id), "ok\n");
        assert_eq!(api.reply(7, id, "-"), "error no_request\n");
    }

    #[test]
    fn preview_requests_belong_to_one_live_session() {
        let mut api = Api::default();
        api.expose(7, &["read"]);
        let old = Caller::Preview(41);
        let new = Caller::Preview(42);
        let id = api.call(old, Some(7), 7, "read", "-", 1).unwrap();
        api.retain_preview_session(Some(41));
        assert_eq!(api.result(new, id), "error no_request\n");
        assert_eq!(api.result(old, id), "pending\n");
        api.retain_preview_session(Some(42));
        assert_eq!(api.take(7), "empty\n");
        assert_eq!(api.result(new, id), "error no_request\n");
        let id = api.call(new, Some(7), 7, "read", "-", 2).unwrap();
        assert!(api.take(7).starts_with("ok "));
        assert_eq!(api.reply(7, id, "00"), "ok\n");
        api.retain_preview_session(None);
        assert_eq!(api.result(new, id), "error no_request\n");
        let id = api
            .call(Caller::Agent(9), Some(7), 7, "read", "-", 3)
            .unwrap();
        api.retain_preview_session(None);
        assert_eq!(api.result(Caller::Agent(9), id), "pending\n");
    }

    #[test]
    fn preview_payload_limit_fits_the_longest_wire_command() {
        let mut api = Api::default();
        let method = "m".repeat(32);
        let target = u32::MAX;
        api.expose(target, &[&method]);
        let payload = "ab".repeat(MAX_PREVIEW_PAYLOAD_HEX / 2);
        let command = format!("app-api call {target} {method} {payload}");
        assert!(command.len() <= crate::open::shm_ring::CMD_PAYLOAD_MAX);
        let caller = Caller::Preview(1);
        let id = api
            .call(caller, Some(target), target, &method, &payload, 1)
            .unwrap();
        assert!(api.take(target).ends_with(&format!("{payload}\n")));
        let full_reply = "cd".repeat(MAX_PAYLOAD_HEX / 2);
        assert_eq!(api.reply(target, id, &full_reply), "ok\n");
        assert_eq!(api.result(caller, id), format!("ok {full_reply}\n"));
        let oversized = format!("{payload}ab");
        assert_eq!(
            api.call(caller, Some(target), target, &method, &oversized, 2),
            Err("payload_too_large")
        );
        assert!(api
            .call(
                Caller::Agent(9),
                Some(target),
                target,
                &method,
                &full_reply,
                2
            )
            .is_ok());
    }

    #[test]
    fn focus_loss_timeout_restart_and_registration_changes_revoke_work() {
        let mut api = Api::default();
        api.expose(1, &["read"]);
        let owner = Caller::Agent(9);
        let id = api.call(owner, Some(1), 1, "read", "-", 0).unwrap();
        api.observe(None, 1);
        assert_eq!(api.result(owner, id), "error no_request\n");
        let id = api.call(owner, Some(1), 1, "read", "-", 2).unwrap();
        api.observe(Some(1), TIMEOUT_NS + 2);
        assert_eq!(api.take(1), "empty\n");
        assert_eq!(api.result(owner, id), "error no_request\n");
        let id = api.call(owner, Some(1), 1, "read", "-", 3).unwrap();
        api.remove(9);
        assert_eq!(api.result(owner, id), "error no_request\n");
        let id = api.call(owner, Some(1), 1, "read", "-", 4).unwrap();
        api.remove(1);
        assert_eq!(api.discover(Some((1, "calculator"))), "error unsupported\n");
        assert_eq!(api.result(owner, id), "error no_request\n");
    }
}
