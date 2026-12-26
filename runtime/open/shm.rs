//! QEMU-only unified shared-memory (VSHM) command, bulk, telemetry, and log engine.
//!
//! Security boundary:
//! - Host-to-guest command (`0x4912_4000`, `0x4914_0000`) and 256 KiB bulk
//!   (`0x4915_0000..0x4918_ffff`) pages are mapped `seL4_CanRead` in `OPEN_RT`.
//! - Guest-to-host control/telemetry (`0x4912_8000`), 16 KiB event ring
//!   (`0x4912_9000..0x4912_cfff`), and 64 KiB log+large-response window
//!   (`0x4913_0000`) are mapped `seL4_AllRights` in `OPEN_RT`.
//! - Display touch rings (`0x4912_0000..0x4912_2fff`) are NEVER mapped here.
//! - Built with `#[cfg(all(qemu_board, target_arch = "aarch64"))]`; physical Moto
//!   and Fogona phones compile to zero-sized no-op stubs.

#[cfg(all(qemu_board, target_arch = "aarch64"))]
mod imp {
    use alloc::string::String;
    use alloc::vec::Vec;
    use core::fmt::Write as _;
    use core::sync::atomic::{fence, Ordering};

    use super::super::abi::*;
    use super::super::shm_ring::*;
    use super::super::{
        appstore, data, device, request, sys, timesync, touch, trusted_ui, vfs, Runtime, HOME_APP,
        MAX_APPS,
    };
    use crate::log;
    use crate::protocol::*;

    const H2G_CMD_HDR_VA: usize = 0x0952_4000;
    const G2H_HDR_VA: usize = 0x0952_8000;
    const G2H_EVENT_RING_VA: usize = 0x0952_9000;
    const G2H_LOG_RING_VA: usize = 0x0953_0000;
    const G2H_LARGE_RESP_VA: usize = 0x0953_8000;
    const H2G_CMD_RING_VA: usize = 0x0954_0000;
    const H2G_BULK_RING_VA: usize = 0x0955_0000;

    #[inline(always)]
    fn ro_u16(addr: usize) -> u16 {
        unsafe { (addr as *const u16).read_volatile() }
    }
    #[inline(always)]
    fn ro_u32(addr: usize) -> u32 {
        unsafe { (addr as *const u32).read_volatile() }
    }
    #[inline(always)]
    fn ro_u64(addr: usize) -> u64 {
        unsafe { (addr as *const u64).read_volatile() }
    }
    #[inline(always)]
    fn rw_u32(addr: usize) -> u32 {
        unsafe { (addr as *const u32).read_volatile() }
    }
    #[inline(always)]
    fn rw_u64(addr: usize) -> u64 {
        unsafe { (addr as *const u64).read_volatile() }
    }
    #[inline(always)]
    fn rw_w32(addr: usize, val: u32) {
        unsafe { (addr as *mut u32).write_volatile(val) }
    }
    #[inline(always)]
    fn rw_w64(addr: usize, val: u64) {
        unsafe { (addr as *mut u64).write_volatile(val) }
    }

    fn zero_pages(base: usize, bytes: usize) {
        let mut off = 0usize;
        while off < bytes {
            unsafe { ((base + off) as *mut u64).write_volatile(0) };
            off += 8;
        }
    }

    /// Invoked from `Log::init()` during `boot()` so host sees `STATE_EARLY_BOOT`
    /// and receives early boot log lines even before `Runtime::new()` finishes.
    pub fn early_init() {
        zero_pages(G2H_HDR_VA, 4096);
        zero_pages(G2H_EVENT_RING_VA, EVENT_RING_CAP * EVENT_BYTES);
        zero_pages(G2H_LOG_RING_VA, LOG_RING_BYTES + LARGE_RESP_BYTES);

        let h_magic = ro_u32(H2G_CMD_HDR_VA + H2G_OFF_MAGIC);
        let h_ver = ro_u32(H2G_CMD_HDR_VA + H2G_OFF_VERSION);
        let h_sess = ro_u32(H2G_CMD_HDR_VA + H2G_OFF_SESSION);
        if h_magic == VSHM_MAGIC && h_ver == VSHM_VERSION && h_sess != 0 {
            rw_w32(G2H_HDR_VA + G2H_OFF_SESSION_ACK, h_sess);
        }
        rw_w32(G2H_HDR_VA + G2H_OFF_GUEST_STATE, STATE_EARLY_BOOT);
        rw_w32(G2H_HDR_VA + G2H_OFF_GUEST_CAPS, ALL_CAPS);
        rw_w32(G2H_HDR_VA + G2H_OFF_BOOT_EPOCH, 1);
        rw_w32(G2H_HDR_VA + G2H_OFF_VERSION, VSHM_VERSION);
        fence(Ordering::Release);
        rw_w32(G2H_HDR_VA + G2H_OFF_MAGIC, VSHM_MAGIC);
    }

    /// Mirrors `Log::write` into the 32 KiB `G2H_LOG_RING` at `0x0953_0000`.
    pub fn write_log(bytes: &[u8]) {
        if bytes.is_empty() || rw_u32(G2H_HDR_VA + G2H_OFF_MAGIC) != VSHM_MAGIC {
            return;
        }
        let head = rw_u64(G2H_HDR_VA + G2H_OFF_LOG_HEAD);
        let ring = unsafe { core::slice::from_raw_parts_mut(G2H_LOG_RING_VA as *mut u8, LOG_RING_BYTES) };
        let new_head = ring_write_wrapped(ring, head, bytes);
        fence(Ordering::Release);
        rw_w64(G2H_HDR_VA + G2H_OFF_LOG_HEAD, new_head);
    }

    pub struct PendingInstall {
        name: String,
        title: String,
        total_len: u32,
        written: u32,
        raw_elf: bool,
        replace: bool,
    }

    pub struct Shm {
        pub signalled: bool,
        session: u32,
        cmd_tail: u32,
        ev_head: u32,
        bulk_tail: u64,
        large_response: LargeResponse,
        boot_epoch: u32,
        telem_seq: u32,
        last_telem_ns: u64,
        last_telem_key: u64,
        touch_seq: u32,
        pending_install: Option<PendingInstall>,
        bulk_scratch: Vec<u8>,
    }

    impl Shm {
        pub const fn new() -> Self {
            Self {
                signalled: false,
                session: 0,
                cmd_tail: 0,
                ev_head: 0,
                bulk_tail: 0,
                large_response: LargeResponse::new(0),
                boot_epoch: 1,
                telem_seq: 0,
                last_telem_ns: 0,
                last_telem_key: 0,
                touch_seq: 0,
                pending_install: None,
                bulk_scratch: Vec::new(),
            }
        }

        /// The current attached Preview session, only while its header is live.
        pub fn live_session(&self) -> Option<u32> {
            let magic = ro_u32(H2G_CMD_HDR_VA + H2G_OFF_MAGIC);
            let version = ro_u32(H2G_CMD_HDR_VA + H2G_OFF_VERSION);
            let session = ro_u32(H2G_CMD_HDR_VA + H2G_OFF_SESSION);
            if magic == VSHM_MAGIC && version == VSHM_VERSION && session != 0 && session == self.session {
                Some(session)
            } else {
                None
            }
        }

        pub fn has_pending_cmd(&self) -> bool {
            let magic = ro_u32(H2G_CMD_HDR_VA + H2G_OFF_MAGIC);
            let ver = ro_u32(H2G_CMD_HDR_VA + H2G_OFF_VERSION);
            let sess = ro_u32(H2G_CMD_HDR_VA + H2G_OFF_SESSION);
            if magic != VSHM_MAGIC || ver != VSHM_VERSION || sess == 0 {
                return false;
            }
            if sess != self.session {
                return true;
            }
            let head = ro_u32(H2G_CMD_HDR_VA + H2G_OFF_CMD_HEAD);
            head != self.cmd_tail && !self.waiting_for_large_ack()
        }

        fn waiting_for_large_ack(&self) -> bool {
            let ack = ro_u32(H2G_CMD_HDR_VA + H2G_OFF_LARGE_ACK);
            fence(Ordering::Acquire);
            self.large_response.blocked(ack)
        }

        pub fn note_touch_delivered(&mut self, now_ns: u64) {
            self.touch_seq = self.touch_seq.wrapping_add(1);
            rw_w32(G2H_HDR_VA + G2H_OFF_LAST_TOUCH_SEQ, self.touch_seq);
            rw_w64(G2H_HDR_VA + G2H_OFF_LAST_TOUCH_NS, now_ns);
        }
    }

    fn read_cmd_slot(idx: u32) -> ShmCmdRaw {
        let base = H2G_CMD_RING_VA + ((idx as usize) & (CMD_RING_CAP - 1)) * CMD_BYTES;
        let mut cmd = ShmCmdRaw {
            req_id: ro_u32(base),
            op: ro_u16(base + 0x04),
            flags: ro_u16(base + 0x06),
            arg0: ro_u32(base + 0x08),
            arg1: ro_u32(base + 0x0c),
            arg2: ro_u64(base + 0x10),
            payload_len: ro_u16(base + 0x18),
            reserved: ro_u16(base + 0x1a),
            payload: [0; CMD_PAYLOAD_MAX],
        };
        let n = (cmd.payload_len as usize).min(CMD_PAYLOAD_MAX);
        unsafe {
            let src = (base + 0x1c) as *const u8;
            for i in 0..n {
                cmd.payload[i] = src.add(i).read_volatile();
            }
        }
        cmd
    }

    fn write_event_slot(idx: u32, ev: &ShmEventRaw) {
        let base = G2H_EVENT_RING_VA + ((idx as usize) & (EVENT_RING_CAP - 1)) * EVENT_BYTES;
        unsafe {
            core::ptr::copy_nonoverlapping(ev as *const ShmEventRaw as *const u8, base as *mut u8, EVENT_BYTES);
        }
    }

    fn write_fixed_cstr(addr: usize, bytes: &[u8]) {
        let n = bytes.len().min(31);
        unsafe {
            let dst = addr as *mut u8;
            for i in 0..n {
                dst.add(i).write_volatile(bytes[i]);
            }
            for i in n..32 {
                dst.add(i).write_volatile(0);
            }
        }
    }

    fn push_event(shm: &mut Shm, req_id: u32, status: i32, arg0: u32, arg1: u32, body: &[u8], now_ns: u64) {
        let mut ev = ShmEventRaw {
            seq: shm.ev_head.wrapping_add(1),
            kind: EV_CMD_DONE,
            flags: 0,
            req_id,
            status,
            arg0,
            arg1,
            timestamp_ns: now_ns,
            payload_len: 0,
            reserved: 0,
            payload: [0; EVENT_PAYLOAD_MAX],
        };
        if body.len() <= EVENT_PAYLOAD_MAX {
            ev.payload_len = body.len() as u16;
            ev.payload[..body.len()].copy_from_slice(body);
        } else {
            let copy_len = body.len().min(LARGE_RESP_BYTES);
            let dst = unsafe { core::slice::from_raw_parts_mut(G2H_LARGE_RESP_VA as *mut u8, LARGE_RESP_BYTES) };
            dst[..copy_len].copy_from_slice(&body[..copy_len]);
            let flags = ro_u32(H2G_CMD_HDR_VA + H2G_OFF_FLAGS);
            let sequence = shm.large_response.publish(flags & H2G_FLAG_LARGE_ACK != 0);
            fence(Ordering::Release);
            rw_w32(G2H_HDR_VA + G2H_OFF_LARGE_RESP_SEQ, sequence);
            ev.flags = EV_FLAG_LARGE_RESP;
            ev.arg0 = copy_len as u32;
            ev.arg1 = sequence;
        }
        write_event_slot(shm.ev_head, &ev);
        shm.ev_head = shm.ev_head.wrapping_add(1);
        fence(Ordering::Release);
        rw_w32(G2H_HDR_VA + G2H_OFF_EV_HEAD, shm.ev_head);
    }

    fn format_err_json(msg: &str) -> Vec<u8> {
        let mut s = String::with_capacity(msg.len() + 24);
        s.push_str("{\"ok\":false,\"error\":\"");
        json_escape_into(&mut s, msg);
        s.push_str("\"}");
        s.into_bytes()
    }

    impl Runtime {
        pub fn shm_init(&mut self) {
            if rw_u32(G2H_HDR_VA + G2H_OFF_MAGIC) != VSHM_MAGIC {
                early_init();
            }
            self.shm.boot_epoch = rw_u32(G2H_HDR_VA + G2H_OFF_BOOT_EPOCH).max(1);
            if self.shm.boot_epoch == 1 {
                self.shm.boot_epoch = self.shm.boot_epoch.wrapping_add(1);
                rw_w32(G2H_HDR_VA + G2H_OFF_BOOT_EPOCH, self.shm.boot_epoch);
            }
            self.shm.ev_head = rw_u32(G2H_HDR_VA + G2H_OFF_EV_HEAD);
            self.shm.large_response = LargeResponse::new(rw_u32(G2H_HDR_VA + G2H_OFF_LARGE_RESP_SEQ));
            self.shm_sync_session();
            self.shm_publish_telemetry(sys::now_ns(), true);
            self.shm_drain_cmds();
        }

        pub fn on_shm_badge(&mut self) {
            self.shm.signalled = true;
            self.shm_drain_cmds();
            self.shm_publish_telemetry(sys::now_ns(), true);
        }

        pub fn shm_poll(&mut self) {
            let drained = self.shm_drain_cmds();
            self.shm.signalled = false;
            self.shm_publish_telemetry(sys::now_ns(), drained > 0);
        }

        fn shm_sync_session(&mut self) -> bool {
            let magic = ro_u32(H2G_CMD_HDR_VA + H2G_OFF_MAGIC);
            let ver = ro_u32(H2G_CMD_HDR_VA + H2G_OFF_VERSION);
            let sess = ro_u32(H2G_CMD_HDR_VA + H2G_OFF_SESSION);
            if magic != VSHM_MAGIC || ver != VSHM_VERSION || sess == 0 {
                self.app_api.retain_preview_session(None);
                self.shm.large_response.reset_session();
                return false;
            }
            if sess != self.shm.session {
                self.app_api.retain_preview_session(Some(sess));
                self.shm.large_response.reset_session();
                let prev = self.shm.session;
                fence(Ordering::Acquire);
                let head = ro_u32(H2G_CMD_HDR_VA + H2G_OFF_CMD_HEAD);
                let bulk_head = ro_u64(H2G_CMD_HDR_VA + H2G_OFF_BULK_HEAD);
                self.shm.session = sess;
                // On cold guest attachment (`prev == 0`), preserve any commands queued
                // during early boot before `OPEN_RT` finished starting. On live session
                // rotation (`prev != 0`), snap cursors to the new host head cleanly.
                if prev == 0 {
                    self.shm.cmd_tail = head.saturating_sub(CMD_RING_CAP as u32);
                    self.shm.bulk_tail = if bulk_head <= BULK_RING_BYTES as u64 { 0 } else { bulk_head };
                } else {
                    self.shm.cmd_tail = head;
                    self.shm.bulk_tail = bulk_head;
                }
                self.shm.pending_install = None;
                rw_w32(G2H_HDR_VA + G2H_OFF_CMD_TAIL, self.shm.cmd_tail);
                rw_w64(G2H_HDR_VA + G2H_OFF_BULK_TAIL, self.shm.bulk_tail);
                rw_w32(G2H_HDR_VA + G2H_OFF_SESSION_ACK, sess);
                rw_w32(G2H_HDR_VA + G2H_OFF_GUEST_CAPS, ALL_CAPS);
                rw_w32(G2H_HDR_VA + G2H_OFF_VERSION, VSHM_VERSION);
                fence(Ordering::Release);
                rw_w32(G2H_HDR_VA + G2H_OFF_MAGIC, VSHM_MAGIC);
            }
            true
        }

        fn shm_publish_telemetry(&mut self, now_ns: u64, force: bool) {
            if rw_u32(G2H_HDR_VA + G2H_OFF_MAGIC) != VSHM_MAGIC {
                return;
            }
            let locked = trusted_ui::locked();
            let opened = trusted_ui::opened();
            let covers = trusted_ui::covers();
            let asleep = self.power.asleep;
            let focused = self.focused;
            let paired = self.agent_paired();
            let agent_on = self.agent_on();
            let home_ready = self.home.is_some();

            let mut flags = u32::from(locked)
                | (u32::from(opened) << 1)
                | (u32::from(trusted_ui::word() & 1 != 0) << 2)
                | (u32::from(covers) << 3)
                | (u32::from(asleep) << 4)
                | (u32::from(focused) << 5)
                | (u32::from(paired) << 6)
                | (u32::from(agent_on) << 7)
                | (u32::from(home_ready) << 8);

            // Bit 2 fallback heuristic if word bits don't encode pin_set: `!opened && locked` means PIN sealed
            if locked && !opened {
                flags |= TF_PIN_SET;
            }

            let guest_state = if asleep {
                STATE_ASLEEP
            } else if locked {
                STATE_LOCKED
            } else {
                STATE_READY
            };

            let (fg_pid, fg_name) = match self.foreground.and_then(|f| self.apps[f].as_ref()) {
                Some(a) => (a.pid, a.name.as_str()),
                None => (0, if home_ready { "home" } else { "apps" }),
            };
            let running_cnt = self.apps.iter().flatten().filter(|a| !a.warm).count() as u32;
            let mode_str = if asleep {
                "asleep"
            } else if locked {
                "lock"
            } else if covers {
                "prompt"
            } else if home_ready && self.foreground == self.home {
                "home"
            } else {
                "app"
            };
            let key = (u64::from(flags) << 32)
                | (u64::from(fg_pid) << 12)
                | (u64::from(running_cnt) << 4)
                | u64::from(guest_state);
            if !force && key == self.shm.last_telem_key && now_ns.wrapping_sub(self.shm.last_telem_ns) < 50_000_000 {
                return;
            }
            self.shm.last_telem_key = key;
            self.shm.last_telem_ns = now_ns;

            rw_w32(G2H_HDR_VA + G2H_OFF_GUEST_STATE, guest_state);

            // Seqlock write: odd -> fields -> fence -> even
            let next_even = self.shm.telem_seq.wrapping_add(2);
            let odd = next_even.wrapping_sub(1);
            rw_w32(G2H_HDR_VA + TELEM_OFF_SEQ, odd);
            fence(Ordering::Release);
            rw_w32(G2H_HDR_VA + TELEM_OFF_FLAGS, flags);
            rw_w32(G2H_HDR_VA + TELEM_OFF_FG_PID, fg_pid);
            rw_w32(G2H_HDR_VA + TELEM_OFF_RUNNING_CNT, running_cnt);
            rw_w32(G2H_HDR_VA + TELEM_OFF_APP_LIMIT, self.app_limit as u32);
            rw_w32(G2H_HDR_VA + TELEM_OFF_PRESENT_CNT, self.frames.flips as u32);
            rw_w64(G2H_HDR_VA + TELEM_OFF_GUEST_NOW_NS, now_ns);
            write_fixed_cstr(G2H_HDR_VA + TELEM_OFF_FG_APP, fg_name.as_bytes());
            write_fixed_cstr(G2H_HDR_VA + TELEM_OFF_MODE_NAME, mode_str.as_bytes());
            fence(Ordering::Release);
            rw_w32(G2H_HDR_VA + TELEM_OFF_SEQ, next_even);
            self.shm.telem_seq = next_even;
        }

        fn shm_drain_cmds(&mut self) -> usize {
            if !self.shm_sync_session() {
                return 0;
            }
            let head = ro_u32(H2G_CMD_HDR_VA + H2G_OFF_CMD_HEAD);
            fence(Ordering::Acquire);
            let mut processed = 0usize;
            while self.shm.cmd_tail != head && processed < CMD_RING_CAP {
                // Leave the next command unread. In particular an app API
                // result must stay queued until its reply can be published.
                if self.shm.live_session().is_none() || self.shm.waiting_for_large_ack() { break; }
                if head.wrapping_sub(self.shm.cmd_tail) > CMD_RING_CAP as u32 {
                    self.shm.cmd_tail = head.wrapping_sub(CMD_RING_CAP as u32);
                }
                let cmd = read_cmd_slot(self.shm.cmd_tail);
                if self.shm.live_session().is_none() { break; }
                self.shm.cmd_tail = self.shm.cmd_tail.wrapping_add(1);
                fence(Ordering::Release);
                rw_w32(G2H_HDR_VA + G2H_OFF_CMD_TAIL, self.shm.cmd_tail);
                processed += 1;

                let plen = (cmd.payload_len as usize).min(CMD_PAYLOAD_MAX);
                let (status, arg0, arg1, body) = self.shm_exec(&cmd, &cmd.payload[..plen]);
                // A response belongs to the session that submitted it. A reconnect may
                // reset the event ring and reuse request IDs before this call returns.
                if self.shm.live_session().is_none() { break; }
                push_event(&mut self.shm, cmd.req_id, status, arg0, arg1, &body, sys::now_ns());
            }
            processed
        }

        fn shm_read_bulk(&mut self, bulk_offset: u64, len: usize) -> Result<usize, i32> {
            let bulk_head = ro_u64(H2G_CMD_HDR_VA + H2G_OFF_BULK_HEAD);
            fence(Ordering::Acquire);
            if self.shm.bulk_scratch.len() < len {
                self.shm.bulk_scratch.resize(len, 0);
            }
            let ring = unsafe { core::slice::from_raw_parts(H2G_BULK_RING_VA as *const u8, BULK_RING_BYTES) };
            ring_read_wrapped(
                ring,
                bulk_head,
                self.shm.bulk_tail,
                bulk_offset,
                len,
                &mut self.shm.bulk_scratch[..len],
            )?;
            self.shm.bulk_tail = bulk_offset.wrapping_add(len as u64);
            fence(Ordering::Release);
            rw_w64(G2H_HDR_VA + G2H_OFF_BULK_TAIL, self.shm.bulk_tail);
            Ok(len)
        }

        fn shm_exec(&mut self, cmd: &ShmCmdRaw, payload: &[u8]) -> (i32, u32, u32, Vec<u8>) {
            let text = core::str::from_utf8(payload).unwrap_or("").trim_end_matches('\0');
            match cmd.op {
                CMD_PING => {
                    let locked = trusted_ui::locked();
                    let asleep = self.power.asleep;
                    let paired = self.agent_paired();
                    let resp = alloc::format!(
                        "{{\"ok\":true,\"pong\":true,\"epoch\":{},\"locked\":{},\"asleep\":{},\"paired\":{}}}",
                        self.shm.boot_epoch, locked, asleep, paired
                    );
                    (0, self.shm.boot_epoch, 0, resp.into_bytes())
                }
                CMD_STATUS => {
                    let s = self.shm_status_json();
                    (0, 0, 0, s.into_bytes())
                }
                CMD_TEXT => {
                    if trusted_ui::locked() || trusted_ui::covers() {
                        return (-13, 0, 0, format_err_json("locked_or_covered"));
                    }
                    let Some(fg) = self.foreground.or(self.home) else {
                        return (-19, 0, 0, format_err_json("no_foreground_app"));
                    };
                    if text.is_empty() {
                        return (0, 0, 0, b"{\"ok\":true,\"events\":0}".to_vec());
                    }
                    let now_us = sys::now_ns() / 1000;
                    let mut count = 0u32;
                    for ch in text.chars() {
                        match ch {
                            '\n' | '\r' => {
                                let code = 0x100 | 0x28;
                                self.event(fg, InputEvent { timestamp_us: now_us, kind: EVENT_KEY_DOWN, code, x: 0, y: 0, value: 1 });
                                self.event(fg, InputEvent { timestamp_us: now_us, kind: EVENT_KEY_UP, code, x: 0, y: 0, value: 0 });
                                count += 2;
                            }
                            '\x08' | '\x7f' => {
                                let code = 0x100 | 0x2a;
                                self.event(fg, InputEvent { timestamp_us: now_us, kind: EVENT_KEY_DOWN, code, x: 0, y: 0, value: 1 });
                                self.event(fg, InputEvent { timestamp_us: now_us, kind: EVENT_KEY_UP, code, x: 0, y: 0, value: 0 });
                                count += 2;
                            }
                            '\t' => {
                                let code = 0x100 | 0x2b;
                                self.event(fg, InputEvent { timestamp_us: now_us, kind: EVENT_KEY_DOWN, code, x: 0, y: 0, value: 1 });
                                self.event(fg, InputEvent { timestamp_us: now_us, kind: EVENT_KEY_UP, code, x: 0, y: 0, value: 0 });
                                count += 2;
                            }
                            c => {
                                self.event(fg, InputEvent { timestamp_us: now_us, kind: EVENT_TEXT, code: 0, x: 0, y: 0, value: c as i32 });
                                count += 1;
                            }
                        }
                    }
                    let resp = alloc::format!("{{\"ok\":true,\"events\":{}}}", count);
                    (0, count, 0, resp.into_bytes())
                }
                CMD_KEY => {
                    let keycode = cmd.arg0 as u16;
                    let action = cmd.arg1; // 0 = up, 1 = down, 2 = tap
                    if keycode == KEY_HOME {
                        if action != 0 {
                            return self.shm_go_home(cmd.flags);
                        }
                        return (0, u32::from(keycode), 0, b"{\"ok\":true}".to_vec());
                    }
                    if keycode == KEY_POWER {
                        if action == 1 || action == 2 {
                            if self.power.asleep { self.screen_on(); } else { self.screen_off(); }
                        }
                        let resp = alloc::format!("{{\"ok\":true,\"asleep\":{},\"locked\":{}}}", self.power.asleep, trusted_ui::locked());
                        return (0, u32::from(keycode), u32::from(self.power.asleep), resp.into_bytes());
                    }
                    if trusted_ui::locked() || trusted_ui::covers() {
                        return (-13, 0, 0, format_err_json("locked_or_covered"));
                    }
                    let Some(fg) = self.foreground.or(self.home) else {
                        return (-19, 0, 0, format_err_json("no_foreground_app"));
                    };
                    let now_us = sys::now_ns() / 1000;
                    if action == 1 || action == 2 {
                        self.event(fg, InputEvent { timestamp_us: now_us, kind: EVENT_KEY_DOWN, code: keycode, x: 0, y: 0, value: 1 });
                    }
                    if action == 0 || action == 2 {
                        self.event(fg, InputEvent { timestamp_us: now_us, kind: EVENT_KEY_UP, code: keycode, x: 0, y: 0, value: 0 });
                    }
                    (0, u32::from(keycode), action, b"{\"ok\":true}".to_vec())
                }
                CMD_LAUNCH_APP => self.shm_launch_app(text, cmd.flags),
                CMD_HOME => self.shm_go_home(cmd.flags),
                CMD_LIST_APPS => {
                    let json = self.shm_list_apps_json();
                    (0, 0, 0, json.into_bytes())
                }
                CMD_UNINSTALL_APP => {
                    let name = text.strip_prefix("/apps/").unwrap_or(text);
                    if matches!(name, ".home" | ".manifests") {
                        let path = appstore::app_path(name);
                        let twin_data_path = if name == ".home" { "/data/.twin-home" } else { "/data/.twin-manifests" };
                        {
                            let _lowered = sys::Lowered::new();
                            let _ = self.fs.unlink(twin_data_path, false);
                            let _ = data::sync(&mut self.fs);
                        }
                        if let Some(orig) = self.fs.image_contents(&path).map(|d| d.to_vec()) {
                            if let Some(f) = self.fs.writable(&path, true, true, 0) {
                                *f = orig;
                            }
                            self.apps_changed();
                        }
                        let resp = alloc::format!("{{\"ok\":true,\"restored\":\"{}\"}}", path);
                        return (0, 0, 0, resp.into_bytes());
                    }
                    if !appstore::valid_name(name) {
                        return (-22, 0, 0, format_err_json("invalid app name"));
                    }
                    let _lowered = sys::Lowered::new();
                    let uninstalled = match self.remove_installed(name, false) {
                        Ok(()) => Ok(()),
                        Err(e) => {
                            // Phone Twin mirrors raw `/apps/<name>` entries into RAM `self.fs`
                            // (outside `self.store`). Support uninstalling them cleanly too.
                            let path = appstore::app_path(name);
                            if !self.fs.local().has_image_app(name) && self.fs.stat(&path).is_some() {
                                self.reap_named(name);
                                let _ = self.fs.unlink(&path, false);
                                self.remove_home_title(name);
                                self.finish_app_change(name, true);
                                Ok(())
                            } else {
                                Err(e)
                            }
                        }
                    };
                    match uninstalled {
                        Ok(()) => {
                            // Keep persisted Phone Twin `/data/.twin-home` and `/data/.twin-manifests`
                            // consistent with the uninstall so a restart never resurrects a removed app.
                            let now = (crate::process::timesync::wall_ns(sys::now_ns()) / 1_000_000_000) as u32;
                            if self.fs.stat("/data/.twin-home").is_some() {
                                if let Some(cur) = self.fs.contents(appstore::TITLES).map(|d| d.to_vec()) {
                                    let _ = self.fs.replace("/data/.twin-home", &cur, now);
                                }
                            }
                            if self.fs.stat("/data/.twin-manifests").is_some() {
                                if let Some(cur) = self.fs.contents(crate::process::manifest::MANIFESTS).map(|d| d.to_vec()) {
                                    let _ = self.fs.replace("/data/.twin-manifests", &cur, now);
                                }
                            }
                            let _ = data::sync(&mut self.fs);
                            let resp = alloc::format!("{{\"ok\":true,\"uninstalled\":\"{}\"}}", name);
                            (0, 0, 0, resp.into_bytes())
                        }
                        Err(e) => (-1, 0, 0, format_err_json(e)),
                    }
                }
                CMD_INSTALL_BEGIN => {
                    let (n_bytes, t_bytes) = split_nul_pair(payload);
                    let name = core::str::from_utf8(n_bytes).unwrap_or("").trim();
                    let title = core::str::from_utf8(t_bytes).unwrap_or("").trim();
                    let raw_elf = cmd.flags & CMD_FLAG_RAW_ELF != 0;
                    let is_twin_meta = raw_elf && matches!(name, ".home" | ".manifests");
                    if name.is_empty() || name.contains('/') || (name.starts_with('.') && !is_twin_meta) {
                        return (-22, 0, 0, format_err_json("invalid install name"));
                    }
                    let title = if title.is_empty() { name } else { title };
                    if !raw_elf {
                        self.store.abort_bundle_upload(name);
                    }
                    self.shm.pending_install = Some(PendingInstall {
                        name: String::from(name),
                        title: String::from(title),
                        total_len: cmd.arg0,
                        written: 0,
                        raw_elf,
                        replace: cmd.flags & CMD_FLAG_REPLACE != 0,
                    });
                    (0, cmd.arg0, 0, b"{\"ok\":true,\"stage\":\"begin\"}".to_vec())
                }
                CMD_INSTALL_CHUNK => {
                    let offset = cmd.arg0 as usize;
                    let len = cmd.arg1 as usize;
                    if len > BULK_RING_BYTES {
                        return (-22, 0, 0, format_err_json("chunk exceeds bulk ring"));
                    }
                    if let Err(e) = self.shm_read_bulk(cmd.arg2, len) {
                        return (e, 0, 0, format_err_json("bulk ring read failed"));
                    }
                    let scratch = core::mem::take(&mut self.shm.bulk_scratch);
                    let raw_bytes = &scratch[..len];
                    let Some(pi) = self.shm.pending_install.as_ref() else {
                        self.shm.bulk_scratch = scratch;
                        return (-22, 0, 0, format_err_json("no active install"));
                    };
                    let name = pi.name.clone();
                    let title = pi.title.clone();
                    let raw_elf = pi.raw_elf;
                    let ok = if raw_elf {
                        self.install_raw_app_chunk_slice(&name, offset, raw_bytes)
                    } else {
                        let now = (timesync::wall_ns(sys::now_ns()) / 1_000_000_000) as u32;
                        self.store.push_bundle_chunk(
                            self.fs.local_mut(),
                            &mut data::AppWindow,
                            &name,
                            &title,
                            offset as u32,
                            raw_bytes,
                            now,
                        ).is_ok()
                    };
                    self.shm.bulk_scratch = scratch;
                    if !ok {
                        self.shm.pending_install = None;
                        if !raw_elf {
                            self.store.abort_bundle_upload(&name);
                        }
                        return (-5, 0, 0, format_err_json("chunk install failed"));
                    }
                    if let Some(pi) = self.shm.pending_install.as_mut() {
                        pi.written = (offset + len) as u32;
                    }
                    (0, (offset + len) as u32, 0, b"{\"ok\":true,\"stage\":\"chunk\"}".to_vec())
                }
                CMD_INSTALL_COMMIT => {
                    let Some(pi) = self.shm.pending_install.take() else {
                        return (-22, 0, 0, format_err_json("no active install"));
                    };
                    let total_len = if cmd.arg0 != 0 { cmd.arg0 } else { pi.written };
                    let expected_sha = if payload.len() >= 32 {
                        let mut h = [0u8; 32];
                        h.copy_from_slice(&payload[..32]);
                        Some(h)
                    } else {
                        None
                    };
                    let (ok, persisted) = if pi.raw_elf {
                        if pi.replace && !matches!(pi.name.as_str(), ".home" | ".manifests") {
                            self.reap_named(&pi.name);
                        }
                        self.finish_raw_app_install_titled(&pi.name, &pi.title, total_len as usize)
                    } else {
                        let _lowered = sys::Lowered::new();
                        let now = (timesync::wall_ns(sys::now_ns()) / 1_000_000_000) as u32;
                        let res = match expected_sha {
                            Some(sha) => self.store.push_bundle_finish_verified(
                                self.fs.local_mut(),
                                &mut data::AppWindow,
                                &pi.name,
                                total_len,
                                sha,
                                now,
                            ),
                            None => self.store.push_bundle_chunk(
                                self.fs.local_mut(),
                                &mut data::AppWindow,
                                &pi.name,
                                &pi.title,
                                total_len,
                                &[],
                                now,
                            ).map(|_| ()),
                        };
                        if res.is_ok() {
                            if pi.replace {
                                self.reap_named(&pi.name);
                            }
                            self.finish_app_change(&pi.name, false);
                            (true, true)
                        } else {
                            (false, false)
                        }
                    };
                    if ok {
                        let resp = alloc::format!(
                            "{{\"ok\":true,\"name\":\"{}\",\"bytes\":{},\"persisted\":{}}}",
                            pi.name, total_len, persisted
                        );
                        (0, total_len, 0, resp.into_bytes())
                    } else {
                        (-5, 0, 0, format_err_json("install commit failed"))
                    }
                }
                CMD_INSTALL_ABORT => {
                    if let Some(pi) = self.shm.pending_install.take() {
                        if !pi.raw_elf {
                            self.store.abort_bundle_upload(&pi.name);
                        }
                    }
                    if !text.is_empty() {
                        self.store.abort_bundle_upload(text);
                    }
                    (0, 0, 0, b"{\"ok\":true,\"aborted\":true}".to_vec())
                }
                CMD_DATA_WRITE => {
                    let rel = text.strip_prefix("/data/").unwrap_or(text);
                    let offset = cmd.arg0 as usize;
                    let len = cmd.arg1 as usize;
                    if len > BULK_RING_BYTES {
                        return (-22, 0, 0, format_err_json("data chunk exceeds bulk ring"));
                    }
                    if len > 0 {
                        if let Err(e) = self.shm_read_bulk(cmd.arg2, len) {
                            return (e, 0, 0, format_err_json("bulk ring read failed"));
                        }
                    }
                    if trusted_ui::locked() && !trusted_ui::opened() {
                        return (-13, 0, 0, format_err_json("locked: /data storage sealed"));
                    }
                    let scratch = core::mem::take(&mut self.shm.bulk_scratch);
                    let slice = if len > 0 { &scratch[..len] } else { &[] };
                    let ok = self.install_data_chunk_slice(rel, offset, slice, cmd.flags & CMD_FLAG_APPEND != 0);
                    self.shm.bulk_scratch = scratch;
                    if ok {
                        let resp = alloc::format!("{{\"ok\":true,\"path\":\"/data/{}\",\"bytes\":{}}}", rel, len);
                        (0, len as u32, 0, resp.into_bytes())
                    } else {
                        (-5, 0, 0, format_err_json("data write failed"))
                    }
                }
                CMD_DATA_READ => {
                    if trusted_ui::locked() && !trusted_ui::opened() {
                        return (-13, 0, 0, format_err_json("locked: /data storage sealed"));
                    }
                    let path = if text.starts_with('/') {
                        String::from(text)
                    } else {
                        alloc::format!("/data/{}", text)
                    };
                    let offset = cmd.arg0 as u64;
                    let max_len = if cmd.arg1 == 0 { LARGE_RESP_BYTES } else { (cmd.arg1 as usize).min(LARGE_RESP_BYTES) };
                    match self.fs.read_at_as(&vfs::Who::RUNTIME, &path, offset, max_len) {
                        Some(bytes) => {
                            let n = bytes.len() as u32;
                            (0, n, 0, bytes)
                        }
                        None => (-2, 0, 0, format_err_json("not found")),
                    }
                }
                CMD_POWER => {
                    match cmd.arg0 {
                        0 => self.screen_on(),
                        1 => self.screen_off(),
                        2 => {
                            if self.power.asleep { self.screen_on(); } else { self.screen_off(); }
                        }
                        3 | 4 => {
                            if !data::sync(&mut self.fs) && data::kept() {
                                log!("/data: unsaved before shm power {}", cmd.arg0);
                            }
                            self.focused = false;
                            device::fill(0, 0, device::WIDTH, device::HEIGHT, 0xff00_0000);
                            let _ = request(EXECUTE, POWER, if cmd.arg0 == 4 { 3 } else { 2 });
                        }
                        _ => return (-22, 0, 0, format_err_json("invalid power op")),
                    }
                    let resp = alloc::format!(
                        "{{\"ok\":true,\"asleep\":{},\"locked\":{},\"opened\":{}}}",
                        self.power.asleep, trusted_ui::locked(), trusted_ui::opened()
                    );
                    (0, u32::from(self.power.asleep), u32::from(trusted_ui::locked()), resp.into_bytes())
                }
                CMD_SET_SETTING => {
                    let words = text.split_whitespace();
                    let resp = self.sys_set(words);
                    if resp.starts_with("ok") {
                        (0, 0, 0, b"{\"ok\":true}".to_vec())
                    } else {
                        (-22, 0, 0, format_err_json(resp.trim()))
                    }
                }
                CMD_SHELL_SYS => {
                    if cmd.payload_len as usize > CMD_PAYLOAD_MAX {
                        return (-22, 0, 0, format_err_json("command payload exceeds VSHM slot"));
                    }
                    let out = self.shm_shell_query(text);
                    (0, out.len() as u32, 0, out.into_bytes())
                }
                _ => (-38, 0, 0, format_err_json("unknown shm opcode")),
            }
        }

        fn shm_go_home(&mut self, flags: u16) -> (i32, u32, u32, Vec<u8>) {
            if flags & CMD_FLAG_NO_WAKE == 0 && self.power.asleep {
                self.screen_on();
            }
            if self.home.is_none() {
                self.start_home(false);
            }
            self.show_home();
            if self.home.is_none() {
                if self.foreground.is_some() {
                    self.set_foreground(None);
                    self.shell.dirty = true;
                }
                request(EXECUTE, OPEN, LAUNCHER);
            }
            let pid = self.home.and_then(|h| self.apps[h].as_ref()).map_or(0, |a| a.pid);
            let resp = alloc::format!(
                "{{\"ok\":true,\"home\":true,\"pid\":{},\"locked\":{},\"asleep\":{}}}",
                pid, trusted_ui::locked(), self.power.asleep
            );
            (0, pid, u32::from(trusted_ui::locked()), resp.into_bytes())
        }

        fn shm_launch_app(&mut self, name_or_path: &str, flags: u16) -> (i32, u32, u32, Vec<u8>) {
            let trimmed = name_or_path.trim();
            if trimmed.is_empty() || trimmed.contains("..") {
                return (-22, 0, 0, format_err_json("invalid app name"));
            }
            if flags & CMD_FLAG_NO_WAKE == 0 && self.power.asleep {
                self.screen_on();
            }
            let path = if trimmed.starts_with('/') {
                String::from(trimmed)
            } else {
                appstore::app_path(trimmed)
            };
            if path == HOME_APP {
                return self.shm_go_home(flags);
            }
            if let Some(n) = (0..MAX_APPS).find(|&n| self.started_from(n, &path)) {
                if self.foreground != Some(n) {
                    self.set_foreground(Some(n));
                    self.refresh(n);
                    self.lifecycle(n, LIFECYCLE_FOCUS_GAINED);
                }
                let pid = self.apps[n].as_ref().map_or(0, |a| a.pid);
                let resp = alloc::format!(
                    "{{\"ok\":true,\"path\":\"{}\",\"pid\":{},\"already_running\":true,\"locked\":{},\"asleep\":{},\"paired\":{}}}",
                    path, pid, trusted_ui::locked(), self.power.asleep, self.agent_paired()
                );
                return (0, pid, u32::from(trusted_ui::locked()), resp.into_bytes());
            }
            if let Err(e) = self.can_launch(&path) {
                return (-2, 0, 0, format_err_json(&e));
            }
            match self.launch(&path, &[], None) {
                Ok(n) => {
                    self.set_foreground(Some(n));
                    if !trusted_ui::locked() && !trusted_ui::covers() && !self.power.asleep {
                        let bg = self.launch_ground();
                        device::fill(0, 0, device::WIDTH, device::HEIGHT, bg);
                    }
                    self.refresh(n);
                    self.lifecycle(n, LIFECYCLE_FOCUS_GAINED);
                    let pid = self.apps[n].as_ref().map_or(0, |a| a.pid);
                    let resp = alloc::format!(
                        "{{\"ok\":true,\"path\":\"{}\",\"pid\":{},\"already_running\":false,\"locked\":{},\"asleep\":{},\"paired\":{}}}",
                        path, pid, trusted_ui::locked(), self.power.asleep, self.agent_paired()
                    );
                    (0, pid, u32::from(trusted_ui::locked()), resp.into_bytes())
                }
                Err(e) => (-5, 0, 0, format_err_json(&e)),
            }
        }

        fn shm_list_apps_json(&self) -> String {
            let titles = self.titles();
            let mut out = String::with_capacity(512);
            let fg_name = self.foreground.and_then(|f| self.apps[f].as_ref()).map_or("", |a| a.name.as_str());
            let _ = core::write!(
                &mut out,
                "{{\"ok\":true,\"locked\":{},\"opened\":{},\"asleep\":{},\"paired\":{},\"pythonReady\":{},\"fg\":\"",
                trusted_ui::locked(),
                trusted_ui::opened(),
                self.power.asleep,
                self.agent_paired(),
                self.fs.stat("/bin/python3").is_some()
                    && self.fs.stat("/lib/python3.12/violet.py").is_some()
                    && self.fs.stat("/lib/python3.12/violet_font.bin").is_some()
            );
            json_escape_into(&mut out, fg_name);
            out.push_str("\",\"apps\":[");
            let mut first = true;
            // Include Home if present
            if self.fs.stat(HOME_APP).is_some() {
                let run_app = self.home.and_then(|h| self.apps[h].as_ref());
                let is_fg = self.home.is_some() && self.foreground == self.home;
                let _ = core::write!(
                    &mut out,
                    "{{\"name\":\"home\",\"path\":\"{}\",\"title\":\"Home\",\"running\":{},\"pid\":{},\"fg\":{}}}",
                    HOME_APP,
                    run_app.is_some(),
                    run_app.map_or(0, |a| a.pid),
                    is_fg
                );
                first = false;
            }
            for path in self.app_entries() {
                let name = path.strip_prefix("/apps/").unwrap_or(&path);
                let title = titles
                    .iter()
                    .find(|(n, _)| n == name)
                    .map_or(name, |(_, t)| t.as_str());
                let run_idx = (0..MAX_APPS).find(|&n| self.started_from(n, &path));
                let run_app = run_idx.and_then(|n| self.apps[n].as_ref()).filter(|a| !a.warm);
                let is_fg = run_idx.is_some() && run_idx == self.foreground;
                if !first {
                    out.push(',');
                }
                first = false;
                out.push_str("{\"name\":\"");
                json_escape_into(&mut out, name);
                out.push_str("\",\"path\":\"");
                json_escape_into(&mut out, &path);
                out.push_str("\",\"title\":\"");
                json_escape_into(&mut out, title);
                let _ = core::write!(
                    &mut out,
                    "\",\"running\":{},\"pid\":{},\"fg\":{}}}",
                    run_app.is_some(),
                    run_app.map_or(0, |a| a.pid),
                    is_fg
                );
            }
            out.push_str("]}");
            out
        }

        fn shm_status_json(&self) -> String {
            let mut out = String::with_capacity(256);
            let fg = self.foreground.and_then(|f| self.apps[f].as_ref());
            let running = self.apps.iter().flatten().filter(|a| !a.warm).count();
            let _ = core::write!(
                &mut out,
                "{{\"ok\":true,\"transport\":\"vshm\",\"epoch\":{},\"locked\":{},\"opened\":{},\"covers\":{},\"asleep\":{},\"focused\":{},\"paired\":{},\"agentOn\":{},\"fgPid\":{},\"running\":{},\"presents\":{},\"fg\":\"",
                self.shm.boot_epoch,
                trusted_ui::locked(),
                trusted_ui::opened(),
                trusted_ui::covers(),
                self.power.asleep,
                self.focused,
                self.agent_paired(),
                self.agent_on(),
                fg.map_or(0, |a| a.pid),
                running,
                self.frames.flips,
            );
            json_escape_into(&mut out, fg.map_or("", |a| a.name.as_str()));
            out.push_str("\"}");
            out
        }

        fn shm_shell_query(&mut self, cmd: &str) -> String {
            let mut words = cmd.split_whitespace();
            match words.next() {
                Some("installed") => self.store.list(),
                Some("running") => {
                    let mut out = String::new();
                    for a in self.apps.iter().flatten().filter(|a| !a.warm) {
                        if !out.is_empty() {
                            out.push(' ');
                        }
                        out.push_str(self.started_as(&a.path));
                    }
                    out.push('\n');
                    out
                }
                Some("device") => String::from("QEMU\n"),
                Some("frames") => {
                    let mut s = touch::describe(&self.ring);
                    s.push(' ');
                    s.push_str(&self.frames.report(sys::now_ns()));
                    s
                }
                Some("get") => {
                    let Some(k) = words.next() else { return String::from("error missing key\n"); };
                    let mut s = self.setting(k).unwrap_or_default();
                    s.push('\n');
                    s
                }
                Some("memory") => {
                    let used = self.apps.iter().flatten().count();
                    alloc::format!("apps={} limit={} presents={}\n", used, self.app_limit, self.frames.flips)
                }
                Some("ui-tree") => self.sys_ui_tree(),
                Some("app-api") => match self.shm.live_session() {
                    Some(session) => self.app_api_owner(super::super::app_api::Caller::Preview(session), words.next().unwrap_or(""), words),
                    None => String::from("error unavailable\n"),
                },
                _ => String::from("error unsupported shm query\n"),
            }
        }
    }
}

#[cfg(not(all(qemu_board, target_arch = "aarch64")))]
mod imp {
    use super::super::Runtime;

    #[inline(always)]
    pub fn early_init() {}
    #[inline(always)]
    pub fn write_log(_bytes: &[u8]) {}

    pub struct Shm;
    impl Shm {
        pub const fn new() -> Self { Self }
        #[inline(always)]
        pub fn has_pending_cmd(&self) -> bool { false }
        #[inline(always)]
        pub fn live_session(&self) -> Option<u32> { None }
        #[inline(always)]
        pub fn note_touch_delivered(&mut self, _now_ns: u64) {}
    }

    impl Runtime {
        #[inline(always)]
        pub fn shm_init(&mut self) {}
        #[inline(always)]
        pub fn on_shm_badge(&mut self) {}
        #[inline(always)]
        pub fn shm_poll(&mut self) {}
    }
}

pub use imp::{early_init, write_log, Shm};
