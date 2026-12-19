//! A short-lived, explicitly approved foreground-to-background session.
//!
//! This is a lifecycle lease, not a credential grant. Keys can only be opened
//! through the unchanged foreground vault. A running background session is
//! terminated on lock, sleep, overlays, network revocation, or pressure.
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
pub struct Lease {
    pub owner: Principal,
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

    pub fn begin(&mut self, owner: Principal, now: u64) -> bool {
        if owner.pid == 0 || self.lease.is_some() {
            return false;
        }
        self.lease = Some(Lease { owner, phase: Phase::Pending, until: now.saturating_add(PROMPT_NS) });
        true
    }

    pub fn pending_for(&self, pid: u32) -> bool {
        self.lease.is_some_and(|l| l.owner.pid == pid && l.phase == Phase::Pending)
    }

    pub fn answer(&mut self, pid: u32, allow: bool, now: u64) -> bool {
        let Some(l) = self.lease.as_mut().filter(|l| l.owner.pid == pid && l.phase == Phase::Pending && now < l.until) else { return false };
        l.phase = if allow { Phase::Approved } else { Phase::Denied };
        l.until = now.saturating_add(APPROVAL_NS);
        true
    }

    /// The prompt answer alone cannot activate a lease. The app must return
    /// to the foreground and pass the canonical credential gate again.
    pub fn activate(&mut self, owner: Principal, ready: bool, now: u64) -> bool {
        let Some(l) = self.lease.as_mut().filter(|l| l.owner == owner && l.phase == Phase::Approved && now < l.until && ready) else { return false };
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
        assert!(s.begin(owner, 0));
        assert!(!s.begin(principal(2), 1));
        assert!(!s.answer(2, true, 2));
        assert!(s.answer(1, true, 3));
        assert!(!s.activate(Principal { pid: 1, digest: [2;32] }, true, 4));
        assert!(!s.activate(owner, false, 4));
        assert!(s.activate(owner, true, 5));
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
        assert!(s.begin(owner, 0));
        assert!(!s.answer(1, true, PROMPT_NS));
        s.forget();
        assert!(s.begin(owner, 0));
        assert!(s.answer(1, false, 1));
        assert!(!s.activate(owner, true, 2));
        s.forget();
        assert!(s.begin(owner, 0));
        assert!(s.answer(1, true, 1));
        assert!(!s.activate(owner, true, APPROVAL_NS + 1));
    }

    #[test]
    fn renew_requires_a_live_same_principal_and_fresh_authorization() {
        let mut s = Sessions::default();
        let owner = principal(1);
        assert!(!s.renew(owner, true, 0));
        assert!(s.begin(owner, 0));
        assert!(!s.renew(owner, true, 1));
        assert!(s.answer(1, true, 2));
        assert!(s.activate(owner, true, 3));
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
        let l = Lease { owner: principal(1), phase: Phase::Active, until: 10 };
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
    fn lease_does_not_cross_process_creation() {
        for n in [2, 190, 11, 387, 435] { assert!(!allows_process_call(n, 0)); }
        assert!(!allows_process_call(120, 0));
        assert!(!allows_process_call(120, 0x4100));
        assert!(allows_process_call(120, 0x100));
        assert!(allows_process_call(4, 0));
    }
}
