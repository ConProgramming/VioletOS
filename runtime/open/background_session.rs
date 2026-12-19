//! A short-lived, explicitly approved foreground-to-background session.
//!
//! This is a lifecycle lease, not a credential grant. Keys can only be opened
//! through the unchanged foreground vault. A running background session is
//! normally terminated on lock. A separate opt-in permits a warm, network-only
//! process to run through lock while the credential vault remains closed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Principal {
    pub pid: u32,
    pub digest: [u8; 32],
}

pub const PROMPT_NS: u64 = 60_000_000_000;
pub const APPROVAL_NS: u64 = 30_000_000_000;
pub const LEASE_NS: u64 = 600_000_000_000;
pub const CHECK_NS: u64 = 100_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Pending,
    Approved,
    Denied,
    Active,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scope {
    Unlocked,
    Locked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Lease {
    pub owner: Principal,
    pub scope: Scope,
    pub phase: Phase,
    pub until: u64,
}

#[derive(Default)]
pub struct Sessions {
    lease: Option<Lease>,
    last_check: u64,
}

impl Sessions {
    pub fn lease(&self) -> Option<Lease> {
        self.lease
    }

    pub fn phase_for(&self, owner: Principal) -> Option<Phase> {
        self.lease.filter(|l| l.owner == owner).map(|l| l.phase)
    }

    pub fn begin(&mut self, owner: Principal, scope: Scope, now: u64) -> bool {
        if owner.pid == 0 || self.lease.is_some() {
            return false;
        }
        self.lease = Some(Lease { owner, scope, phase: Phase::Pending, until: now.saturating_add(PROMPT_NS) });
        true
    }

    pub fn pending_for(&self, pid: u32) -> bool {
        self.lease.is_some_and(|l| l.owner.pid == pid && l.phase == Phase::Pending)
    }

    pub fn answer(&mut self, pid: u32, scope: Scope, allow: bool, now: u64) -> bool {
        let Some(l) = self.lease.as_mut().filter(|l| l.owner.pid == pid && l.scope == scope && l.phase == Phase::Pending && now < l.until) else { return false };
        l.phase = if allow { Phase::Approved } else { Phase::Denied };
        l.until = now.saturating_add(APPROVAL_NS);
        true
    }

    /// The prompt answer alone cannot activate a lease. The app must return
    /// to the foreground and pass the canonical credential gate again.
    pub fn activate(&mut self, owner: Principal, scope: Scope, ready: bool, now: u64) -> bool {
        let Some(l) = self.lease.as_mut().filter(|l| l.owner == owner && l.scope == scope && l.phase == Phase::Approved && now < l.until && ready) else { return false };
        l.phase = Phase::Active;
        l.until = now.saturating_add(LEASE_NS);
        self.last_check = now;
        true
    }

    /// Renew only an already active lease under a fresh runtime check. An
    /// expired, pending, revoked or different principal cannot be revived.
    pub fn renew(&mut self, owner: Principal, ready: bool, now: u64) -> bool {
        let Some(l) = self.lease.as_mut().filter(|l| l.owner == owner
            && l.phase == Phase::Active && now < l.until && ready) else { return false };
        l.until = now.saturating_add(LEASE_NS);
        self.last_check = now;
        true
    }

    pub fn locked_active_for(&self, pid: u32) -> bool {
        self.lease.is_some_and(|l| l.owner.pid == pid && l.phase == Phase::Active && l.scope == Scope::Locked)
    }

    pub fn active_for(&self, pid: u32) -> bool {
        self.lease.is_some_and(|l| l.owner.pid == pid && l.phase == Phase::Active)
    }

    /// An awake, authorized app stays Cached under normal pressure instead of
    /// freezing solely because it has been behind for fifteen seconds.
    pub fn effective_left(&self, pid: u32, left: u64, now: u64, grace: u64) -> u64 {
        if self.lease.is_some_and(|l| l.owner.pid == pid && l.phase == Phase::Active && now < l.until) {
            left.max(now.saturating_sub(grace))
        } else {
            left
        }
    }

    pub fn check_due(&mut self, now: u64) -> bool {
        if now.saturating_sub(self.last_check) < CHECK_NS {
            return false;
        }
        self.last_check = now;
        true
    }

    pub fn forget(&mut self) {
        self.lease = None;
    }
}

/// An opted-in app has to be a network-only app, without a declared camera,
/// microphone, audio, installation, or other device capability that it could
/// hold across lock. The app's manifest is already bounded by Runtime.
pub fn network_only_manifest(manifest: &str) -> bool {
    let mut caps = manifest.lines()
        .filter_map(|line| line.split('#').next().and_then(|l| l.split_once(':')))
        .filter(|(key, _)| key.trim() == "caps")
        .flat_map(|(_, value)| value.split(|c: char| c.is_whitespace() || c == ',').filter(|s| !s.is_empty()));
    caps.next() == Some("net") && caps.all(|cap| cap == "net")
}

/// System control commands available to a retained background process. All
/// ordinary system privileges still apply when the app is foreground/unlocked.
pub fn hidden_command(line: &str) -> bool {
    let mut words = line.split_whitespace();
    match words.next() {
        Some("background-session") => matches!(words.next(), Some("status" | "status-locked" | "renew")) && words.next().is_none(),
        Some("notify") => words.next().is_some(),
        _ => false,
    }
}

/// A process with a live lease cannot export its in-memory credential keys
/// into another process. Threads remain allowed.
pub fn allows_process_call(number: u32, flags: u32) -> bool {
    match number {
        2 | 190 | 11 | 387 | 435 => false, // fork, vfork, execve, execveat, clone3
        120 => flags & 0x100 != 0 && flags & 0x4000 == 0, // clone: threads only
        _ => true,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Revocation {
    Keep,
    /// Expiry/pressure while the canonical app is freshly confirmed foreground:
    /// its ordinary foreground vault session can continue.
    ForegroundOnly,
    /// Otherwise memory may contain keys while hidden. Destroy the owner.
    End,
}

pub fn revocation(
    lease: Lease, now: u64, principal_ok: bool, display_ready: bool,
    foreground_ready: bool, normal_pressure: bool, shield_frozen: bool,
) -> Revocation {
    if !principal_ok || !display_ready || shield_frozen {
        return Revocation::End;
    }
    if now >= lease.until || !normal_pressure {
        if foreground_ready { Revocation::ForegroundOnly } else { Revocation::End }
    } else {
        Revocation::Keep
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn principal(pid: u32) -> Principal { Principal { pid, digest: [1; 32] } }

    #[test]
    fn prompt_bound_to_identity_and_fresh_foreground() {
        let mut s = Sessions::default();
        let owner = principal(1);
        assert!(s.begin(owner, Scope::Unlocked, 0));
        assert!(!s.begin(principal(2), Scope::Unlocked, 1));
        assert!(!s.answer(2, Scope::Unlocked, true, 2));
        assert!(s.answer(1, Scope::Unlocked, true, 3));
        assert!(!s.activate(Principal { pid: 1, digest: [2;32] }, Scope::Unlocked, true, 4));
        assert!(!s.activate(owner, Scope::Unlocked, false, 4));
        assert!(s.activate(owner, Scope::Unlocked, true, 5));
        assert!(s.active_for(1));
        assert!(!s.active_for(2));
        assert_eq!(s.effective_left(1, 0, 20_000_000_000, 5_000_000_000), 15_000_000_000);
        assert_eq!(s.effective_left(2, 0, 20_000_000_000, 5_000_000_000), 0);
        assert_eq!(s.effective_left(1, 0, LEASE_NS + 5, 5_000_000_000), 0);
    }

    #[test]
    fn denial_and_timeout_are_not_grants() {
        let mut s = Sessions::default();
        let owner = principal(1);
        assert!(s.begin(owner, Scope::Unlocked, 0));
        assert!(!s.answer(1, Scope::Unlocked, true, PROMPT_NS));
        s.forget();
        assert!(s.begin(owner, Scope::Unlocked, 0));
        assert!(s.answer(1, Scope::Unlocked, false, 1));
        assert!(!s.activate(owner, Scope::Unlocked, true, 2));
        s.forget();
        assert!(s.begin(owner, Scope::Unlocked, 0));
        assert!(s.answer(1, Scope::Unlocked, true, 1));
        assert!(!s.activate(owner, Scope::Unlocked, true, APPROVAL_NS + 1));
    }

    #[test]
    fn renew_requires_a_live_same_principal_and_fresh_authorization() {
        let mut s = Sessions::default();
        let owner = principal(1);
        assert!(!s.renew(owner, true, 0));
        assert!(s.begin(owner, Scope::Unlocked, 0));
        assert!(!s.renew(owner, true, 1));
        assert!(s.answer(1, Scope::Unlocked, true, 2));
        assert!(s.activate(owner, Scope::Unlocked, true, 3));
        assert!(!s.renew(principal(2), true, 4));
        assert!(!s.renew(owner, false, 4));
        assert!(s.renew(owner, true, LEASE_NS / 2));
        assert_eq!(s.lease().unwrap().until, LEASE_NS + LEASE_NS / 2);
        assert!(!s.renew(owner, true, LEASE_NS + LEASE_NS / 2));
        s.forget();
        assert!(!s.renew(owner, true, LEASE_NS + 1));
    }

    #[test]
    fn revoke_even_when_hidden_or_frozen_and_preserve_safe_foreground() {
        let l = Lease { owner: principal(1), scope: Scope::Unlocked, phase: Phase::Active, until: 10 };
        assert_eq!(revocation(l, 5, true, true, false, true, false), Revocation::Keep);
        assert_eq!(revocation(l, 5, true, false, false, true, false), Revocation::End);
        assert_eq!(revocation(l, 5, true, false, true, true, false), Revocation::End);
        assert_eq!(revocation(l, 5, true, true, false, false, false), Revocation::End);
        assert_eq!(revocation(l, 5, true, true, false, true, true), Revocation::End);
        assert_eq!(revocation(l, 5, false, true, false, true, false), Revocation::End);
        assert_eq!(revocation(l, 10, true, true, false, true, false), Revocation::End);
        assert_eq!(revocation(l, 10, true, true, true, true, false), Revocation::ForegroundOnly);
        assert_eq!(revocation(l, 5, true, true, true, false, false), Revocation::ForegroundOnly);
    }

    #[test]
    fn locked_scope_needs_its_own_approval_and_cannot_follow_old_scope_or_pid() {
        let mut s = Sessions::default();
        let owner = principal(1);
        assert!(s.begin(owner, Scope::Locked, 0));
        assert!(!s.answer(1, Scope::Unlocked, true, 1));
        assert!(!s.answer(2, Scope::Locked, true, 2));
        assert!(s.answer(1, Scope::Locked, true, 3));
        assert!(!s.activate(owner, Scope::Unlocked, true, 4));
        assert!(!s.activate(owner, Scope::Locked, false, 4));
        assert!(s.activate(owner, Scope::Locked, true, 5));
        assert!(s.locked_active_for(1));
        assert!(!s.locked_active_for(2));
        assert!(s.renew(owner, true, 6));
        assert!(!s.renew(owner, false, 7));
        s.forget();
        assert!(!s.locked_active_for(1));
        assert!(!s.renew(owner, true, 8));
    }

    #[test]
    fn retained_control_is_limited_to_network_only_manifest_and_background_commands() {
        assert!(network_only_manifest("caps: net\nwhy: Messages"));
        assert!(network_only_manifest("caps: net, net # duplicate"));
        for manifest in ["", "caps: camera, net", "caps: net\ncaps: mic", "caps: net, unknown"] {
            assert!(!network_only_manifest(manifest));
        }
        for command in ["background-session request-locked", "background-session renew more", "notifications", "power off", "consent net", "get time.city", "open settings", "set relay x", "notify"] {
            assert!(!hidden_command(command), "{command}");
        }
        for command in ["background-session status", "background-session status-locked", "background-session renew", "notify new message"] {
            assert!(hidden_command(command), "{command}");
        }
    }

    #[test]
    fn lease_does_not_cross_process_creation() {
        for n in [2, 190, 11, 387, 435] { assert!(!allows_process_call(n, 0)); }
        assert!(!allows_process_call(120, 0));
        assert!(!allows_process_call(120, 0x4100));
        assert!(allows_process_call(120, 0x100));
        assert!(allows_process_call(4, 0));
    }
}
