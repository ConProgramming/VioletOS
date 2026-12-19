//! Runtime enforcement for one ephemeral background credential-bearing app.
//! This does not unwrap keys behind an app's back or bypass the normal vault.
use alloc::string::String;
use super::{background_session::{self, Phase, Principal, Revocation, Scope}, lifecycle, policy, sys, trusted_ui, Runtime, RESERVE_PAGES};

impl Runtime {
    fn background_principal(&self, i: usize) -> Option<Principal> {
        let app = self.apps[i].as_ref()?;
        if app.pid == 0 || self.profile(i).origin != policy::Origin::Installed
            || self.started_as(&app.path).strip_prefix("/apps/") != Some(app.owner.as_str())
            || !self.holds(i, policy::Cap::Net)
            || self.apps.iter().enumerate().any(|(j, other)| {
                j != i && other.as_ref().is_some_and(|a| a.owner == app.owner)
            })
            || app.threads.iter().any(|t| t.sig.vfork.is_some())
        {
            return None;
        }
        Some(Principal { pid: app.pid, digest: app.digest })
    }

    fn locked_background_manifest(&self, i: usize) -> bool {
        background_session::network_only_manifest(self.profile(i).text())
    }

    /// Whether even an authorized process must be treated as hidden by the
    /// system command path. The live lease never grants foreground privileges.
    pub(super) fn background_restricted(&mut self, i: usize) -> bool {
        self.apps[i].as_ref().is_some_and(|app| self.background.locked_active_for(app.pid))
            && (self.foreground != Some(i) || !self.credential_foreground_ready(i))
    }

    fn background_pressure_normal(&self) -> bool {
        lifecycle::pressure(self.pool.available(), RESERVE_PAGES, self.life.pressure) == lifecycle::Pressure::Normal
    }

    fn background_foreground(&mut self, i: usize) -> bool {
        self.credential_foreground_ready(i)
            && self.background_principal(i).is_some()
            && self.background_pressure_normal()
            && self.apps[i].as_ref().is_some_and(|a| a.frozen.is_none())
    }

    pub(super) fn background_command(&mut self, i: usize, mut words: core::str::SplitWhitespace<'_>) -> String {
        let Some(owner) = self.background_principal(i) else {
            return "inactive\n".into();
        };
        let action = words.next();
        if words.next().is_some() {
            return "error usage: background-session request|request-locked|status|status-locked|renew|stop\n".into();
        }
        let phase = self.background.phase_for(owner);
        let current_scope = self.background.lease().filter(|l| l.owner == owner).map(|l| l.scope);
        let active_status = if current_scope == Some(Scope::Locked) { "active-locked\n" } else { "active\n" };
        match action {
            Some("status" | "status-locked") => match phase {
                Some(Phase::Active) => active_status,
                Some(Phase::Approved) => "approved\n",
                Some(Phase::Pending) => "pending\n",
                Some(Phase::Denied) => "denied\n",
                None => "inactive\n",
            }.into(),
            Some(kind @ ("request" | "request-locked")) => {
                let scope = if kind == "request-locked" { Scope::Locked } else { Scope::Unlocked };
                // An unanswered prompt or an active lease can be observed
                // while behind; neither will create or renew a new grant.
                // A request for a different scope cannot collect the other
                // prompt's approval. Stop the existing session first.
                if current_scope.is_some_and(|current| current != scope) { return "busy\n".into(); }
                if phase == Some(Phase::Active) { return active_status.into(); }
                if phase == Some(Phase::Pending) { return "pending\n".into(); }
                if !self.background_foreground(i) || (scope == Scope::Locked && !self.locked_background_manifest(i)) { return "inactive\n".into(); }
                if phase == Some(Phase::Denied) {
                    self.background.forget();
                    return "denied\n".into();
                }
                let now = sys::now_ns();
                if phase == Some(Phase::Approved) {
                    return if self.background.activate(owner, scope, true, now) {
                        active_status.into()
                    } else {
                        self.background.forget();
                        "inactive\n".into()
                    };
                }
                if self.background.lease().is_some() { return "busy\n".into(); }
                if self.request_background_prompt(i, owner.pid, scope) {
                    self.background.begin(owner, scope, now);
                    "pending\n".into()
                } else { "inactive\n".into() }
            }
            Some("renew") => {
                let now = sys::now_ns();
                // Renew only the identical, unexpired, explicitly approved
                // scope under a fresh trusted Display check.
                let ready = self.background.lease().is_some_and(|lease| {
                    lease.phase == Phase::Active && lease.owner == owner
                        && self.background_decision(i, lease, now, true) == Revocation::Keep
                });
                if self.background.renew(owner, ready, now) {
                    active_status.into()
                } else {
                    "inactive\n".into()
                }
            }
            Some("stop") => {
                // Releasing from the foreground leaves a normal foreground
                // vault session. A hidden process must instead drop its
                // keys and exit, or let Runtime revoke/reap it.
                if phase.is_some() && self.background_foreground(i) {
                    self.background_process_gone(owner.pid);
                    "inactive\n".into()
                } else { "error foreground required\n".into() }
            }
            _ => "error usage: background-session request|request-locked|status|status-locked|renew|stop\n".into(),
        }
    }

    /// Pending approvals, and leases, never follow a reused PID or app exit.
    pub(super) fn background_process_gone(&mut self, pid: u32) {
        if let Some(l) = self.background.lease().filter(|l| l.owner.pid == pid) {
            self.background.forget();
            if l.phase == Phase::Pending {
                trusted_ui::withdraw_background_prompt(pid);
            }
        }
    }

    fn background_cheap_ready(&self) -> bool {
        self.focused && !self.power.asleep && !trusted_ui::locked()
            && !trusted_ui::covers() && trusted_ui::opened()
            && !trusted_ui::credential_cable()
    }

    fn background_decision(&mut self, i: usize, l: background_session::Lease, now: u64, fresh: bool) -> Revocation {
        let principal_ok = self.background_principal(i) == Some(l.owner) && !self.quarantined(i)
            && (l.scope != Scope::Locked || self.locked_background_manifest(i));
        let shield_frozen = self.apps[i].as_ref().is_none_or(|a| a.frozen.is_some() || a.life.state == lifecycle::State::Frozen);
        let normal_pressure = self.background_pressure_normal();
        let display_ready = match l.scope {
            Scope::Unlocked => self.background_cheap_ready() && (!fresh || trusted_ui::credential_activity_ready()),
            Scope::Locked => {
                // The current Display state can lag a lock or screen power
                // change. On any transition query the trusted gate instead
                // of reasoning from a stale focus flag.
                let ready = if fresh || !self.background_cheap_ready() {
                    trusted_ui::retained_activity_ready()
                } else { true };
                ready && !trusted_ui::credential_cable() && trusted_ui::opened()
            }
        };
        let foreground_ready = if now >= l.until || !normal_pressure {
            self.foreground == Some(i) && self.credential_foreground_ready(i)
        } else { false };
        background_session::revocation(l, now, principal_ok, display_ready, foreground_ready, normal_pressure, shield_frozen)
    }

    /// Return true when the trapped process was reaped. Every syscall from a
    /// credential-bearing session is checked at the trusted boundary, so a
    /// stale application timer cannot send or commit under a lock/overlay.
    pub(super) fn background_call_revoked(&mut self, i: usize) -> bool {
        let Some(l) = self.background.lease().filter(|l| l.phase == Phase::Active
            && self.apps[i].as_ref().is_some_and(|a| a.pid == l.owner.pid)) else { return false };
        self.enforce_background(i, l, sys::now_ns(), true)
    }

    fn enforce_background(&mut self, i: usize, l: background_session::Lease, now:u64, fresh:bool)->bool {
        match self.background_decision(i, l, now, fresh) {
            Revocation::Keep => false,
            Revocation::ForegroundOnly => {
                self.background.forget();
                false
            }
            Revocation::End => {
                // A frozen or hidden owner cannot prove it wiped decrypted
                // credentials. Destroy its process tree rather than park it.
                self.background.forget();
                self.end_family(i, 137);
                if let Some(app) = self.apps[i].as_mut() {
                    app.exit_code = Some(137);
                    self.reap(i);
                }
                true
            }
        }
    }

    /// The runtime's own pass also revokes idle, blocked or frozen sessions;
    /// no pending socket completion or lifecycle thaw is necessary.
    pub(super) fn poll_background(&mut self, now: u64) {
        let Some(l) = self.background.lease() else { return };
        let index = self.apps.iter().position(|a| a.as_ref().is_some_and(|a| a.pid == l.owner.pid));
        let Some(i) = index else {
            self.background_process_gone(l.owner.pid);
            return;
        };
        if l.phase != Phase::Active {
            // The trusted prompt covers the app while pending, which is not
            // a reason to cancel it. Leaving the front, lock or expiry is.
            if self.foreground != Some(i) || !self.focused || self.power.asleep
                || trusted_ui::locked() || trusted_ui::credential_cable() || now >= l.until
                || self.background_principal(i) != Some(l.owner) {
                self.background_process_gone(l.owner.pid);
            }
            return;
        }
        let fresh = self.background.check_due(now);
        self.enforce_background(i, l, now, fresh);
    }
}
