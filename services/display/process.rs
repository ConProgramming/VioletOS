//! The Display process: the system compositor and the trusted system UI
//! (system/compositor/README.md) over the real framebuffer. It alone maps
//! scanout. Built-in apps draw into private 240x400 surfaces and the Open
//! Runtime into a 720x1600 one, both mapped here read-only; a present names
//! the rows that changed, and only the rows that are the client's are
//! composed. The band, the lock screen, the passcode pad and the prompts are
//! drawn here, and touches are read here first. The requests themselves are
//! system/compositor/server.rs; this file is the board under it.
use crate::protocol::*;
#[path = "../../system/compositor/blit.rs"]
mod blit;
#[path = "../../system/compositor/display.rs"]
mod display;
#[path = "../../system/compositor/planes.rs"]
mod planes;
#[path = "../../system/compositor/scene.rs"]
mod scene;
#[path = "../../system/compositor/server.rs"]
mod server;
#[path = "../../system/compositor/trusted.rs"]
mod trusted;
#[path = "../../system/compositor/ui.rs"]
mod ui;
/// The Moto G Play 2024's beam (the DSI timing engine's line counter).
#[cfg(fogona_beam)]
#[path = "../../targets/moto-g-play-2024/intf_beam.rs"]
mod intf_beam;
/// Which rows of the Moto G Play 2024's cached scanout Display's cache may hold.
#[cfg(fogona_cached_scanout)]
#[path = "../../targets/moto-g-play-2024/scanout_cache.rs"]
mod scanout_cache;
mod shm_touch;
use display::{Hardware, CLASSIC_W, FLIP_LATE_MS, PIXELS, TAIL_WORDS};
use scene::{Damage, Rect, SCREEN, W};

/// Scanout (cached on moto, double-buffered uncached on Fogona), built-in app
/// surfaces, the Open Runtime's two surfaces (read-only), Touch's interrupt ring
/// (handset, read-only) and the page shared with Storage for the key block.
const SCANOUT: usize = 0x0800_0000;
const SCANOUT_BUFFERS: [usize; 2] = [SCANOUT, 0x0880_0000];
const SURFACES: usize = 0x0600_0000;
const SURFACE_STEP: usize = 0x10_0000;
const OPEN_SURFACE: [usize; 2] = [0x0a20_0000, 0x0aa0_0000];
const RING: usize = 0x0980_7000;
const KEY_WINDOW: usize = 0x0981_0000;
/// Handset: Display's status page, which USB Diagnostics reads
/// (`moto-package display-status`), and the display engine's registers:
/// DISP_OVL0 (0x1400b000; writable only in a `display_overlay` build on
/// the AArch64 handset, and only once the M4U confines it: `M4U_RECORD`)
/// and SMI larb0 (0x14003000, read-only), the display's port to memory.
const STATUS: usize = 0x0981_1000;
const OVL: usize = 0x0982_0000;
const LARB0: usize = 0x0982_1000;
/// The M4U (0x10205000, read-only): the IOMMU on larb0's way to memory,
/// which the supervisor programs (system/supervisor/m4u.rs).
const M4U: usize = 0x0982_2000;
/// Handset: MIPI DSI0 (0x14014000), for panel backlight DCS 0x51 (WRDISBV)
/// during video-mode VFP blanking (`DSI_VM_CMD_CON`).
const DSI0: usize = 0x0982_3000;
/// Moto G Play 2024: the display engine's DSI timing engine (MDSS INTF_1's
/// page, 0x05e6b000), for the beam (intf_beam.rs): where the supervisor maps
/// it with the other MDSS pages (FG_DISPLAY_MDSS_VA + 6 pages, FG_INTF_1).
#[cfg(fogona_beam)]
const INTF: usize = 0x0983_6000;
const DSI_START: usize = 0x000;
const DSI_VM_CMD_CON: usize = 0x130;
const DSI_VM_CMD_DATA0: usize = 0x134;
const DSI_VM_CMD_START: u32 = 1 << 16;
/// Motorola ellis (`djn_nt36525b_a`) factory max-brightness cap from DTBO.
const PANEL_MAX_BRIGHTNESS: u32 = 0x666;
/// Fogona (SM6225 DPU v6.10.0) MDSS/DSI0 + RO apps-smmu CB3 pages mapped by fogona_supervisor.h.
const FG_MDSS_HW: usize = 0x0983_0000;
const FG_MDP_TOP: usize = 0x0983_1000;
const FG_CTL_0: usize = 0x0983_2000;
const FG_VIG0: usize = 0x0983_3000;
const FG_DMA0: usize = 0x0983_4000;
const FG_LM_0: usize = 0x0983_5000;
const FG_INTF_1: usize = 0x0983_6000;
const FG_DSI0: usize = 0x0983_7000;
const FG_SMMU_CB3: usize = 0x0983_8000;
const FG_SCANOUT_PA: [u32; 2] = [0x5c00_0000, 0x5c60_0000];
const FG_OPEN_SURFACE_PA: [u32; 2] = [0xd600_0000, 0xd680_0000];
const FG_SMMU_CB3_L1_PA: u32 = 0xc690_9000;
const MDP_INTR2_EN: usize = 0x008;
const MDP_INTR2_CLEAR: usize = 0x02c;
const MDP_INTR_EN: usize = 0x010;
const MDP_INTR_STATUS: usize = 0x014;
const MDP_INTR_CLEAR: usize = 0x018;
const MDP_HIST_INTR_EN: usize = 0x01c;
const MDP_HIST_INTR_CLEAR: usize = 0x024;
const MDP_CLK_CTRL1: usize = 0x2ac;
const MDP_INTR_INTF1_VSYNC: u32 = 1 << 27;
const CTL_LAYER_0: usize = 0x000;
const CTL_FLUSH: usize = 0x018;
const CTL_LAYER_EXT0: usize = 0x040;
const CTL_LAYER_EXT1: usize = 0x070;
const CTL_LAYER_EXT2: usize = 0x0a0;
const CTL_LAYER_EXT3: usize = 0x0b8;
const CTL_INTF_ACTIVE: usize = 0x0f4;
const CTL_FETCH_PIPE_ACTIVE: usize = 0x0fc;
const CTL_INTF_MASTER: usize = 0x134;
const CTL_FLUSH_VIG0: u32 = 1 << 0;
const CTL_FLUSH_LM0: u32 = 1 << 6;
const CTL_FLUSH_DMA0: u32 = 1 << 11;
const CTL_FLUSH_CTL: u32 = 1 << 17;
const CTL_INTF1_BIT: u32 = 1 << 1;
const CTL_LAYER0_DUAL: u32 = (1 << 24) | (2 << 0) | (3 << 18); // BORDER_OUT | VIG0@STG0 | DMA0@STG1
const CTL_FETCH_VIG0: u32 = 1 << 16;
const CTL_FETCH_DMA0: u32 = 1 << 0;
const SSPP_SRC_SIZE: usize = 0x000;
const SSPP_SRC_IMG_SIZE: usize = 0x004;
const SSPP_SRC_XY: usize = 0x008;
const SSPP_OUT_SIZE: usize = 0x00c;
const SSPP_OUT_XY: usize = 0x010;
const SSPP_SRC0_ADDR: usize = 0x014;
const SSPP_YSTRIDE0: usize = 0x024;
const SSPP_YSTRIDE1: usize = 0x028;
const SSPP_SRC_FORMAT: usize = 0x030;
const SSPP_UNPACK_PATTERN: usize = 0x034;
const SSPP_OP_MODE: usize = 0x038;
const SSPP_DANGER_LUT: usize = 0x060;
const SSPP_SAFE_LUT: usize = 0x064;
const SSPP_CREQ_LUT0: usize = 0x068;
const SSPP_CREQ_LUT1: usize = 0x06c;
const SSPP_QOS_CTRL: usize = 0x074;
const SSPP_DECIMATION: usize = 0x0b4;
const SSPP_SW_PIX_EXT_C0_LR: usize = 0x100;
const SSPP_SW_PIX_EXT_C0_TB: usize = 0x104;
const SSPP_SW_PIX_EXT_C0_REQ: usize = 0x108;
const SSPP_SW_PIX_EXT_C1C2_LR: usize = 0x110;
const SSPP_SW_PIX_EXT_C1C2_TB: usize = 0x114;
const SSPP_SW_PIX_EXT_C1C2_REQ: usize = 0x118;
const SSPP_SW_PIX_EXT_C3_LR: usize = 0x120;
const SSPP_SW_PIX_EXT_C3_TB: usize = 0x124;
const SSPP_SW_PIX_EXT_C3_REQ: usize = 0x128;
const SSPP_CDP_CNTL: usize = 0x134;
const SSPP_UBWC_ERR: usize = 0x138;
const VIG0_QSEED3_OP_MODE: usize = 0xa00;
const LM_BLEND0_OP: usize = 0x020;
const LM_BLEND0_CONST_ALPHA: usize = 0x024;
const LM_BLEND1_OP: usize = 0x038;
const LM_BLEND1_CONST_ALPHA: usize = 0x03c;
const LM_BLEND_OPAQUE_OP: u32 = 0x0000_0100;
/// SM6225 DPU v6 LM stage blend: SRC_A * FG + (1 - SRC_A) * BG (`FG_ALPHA_FG_PIXEL | BG_ALPHA_FG_PIXEL | BG_INV_ALPHA`).
const LM_BLEND_ALPHA_OP: u32 = 0x0000_0602;
const LM_BLEND_OPAQUE_ALPHA: u32 = 0x00ff_0000;
const INTF_TIMING_EN: usize = 0x800;
/// INTF_1's frame and line counters on (bits 0 and 1): the flips wait on the frame count and
/// the Open Runtime reads the line (runtime/open/display.rs). ABL may leave them off.
const INTF_FRAME_LINE_COUNT_EN: usize = 0x8a8;
const INTF_FRAME_COUNT: usize = 0x8ac;
/// The Moto G Play 2024's page flips (PR 148): two scanout buffers and the zero-copy layer,
/// flipped on the panel's VSync. Off with the beam (`fogona_beam`, the default), where none of
/// their code is built: the handset's catalog has a fixed window.
const FLIPS: bool = cfg!(all(fogona_board, not(fogona_beam)));
const INTF_INTR_EN: usize = 0x9c0;
const INTF_INTR_CLEAR: usize = 0x9c8;
const DSI_ERR_INT_MASK0: usize = 0x10c;
const DSI_INT_CTRL: usize = 0x110;
/// The supervisor's record of the M4U, read-only (supervisor.c `m4u_state`):
/// PT_BASE, the protect page, the display ports translated, then the faults
/// since boot.
const M4U_RECORD: usize = 0x0981_2000;
const FP_STATE: usize = 0x0981_3000;
/// Where scanout and the Open Runtime's surfaces are (supervisor.c): 8 MiB
/// each, one after the other.
const SCANOUT_PA: u32 = 0x7945_0000;
const OPEN_SURFACE_PA: [u32; 2] = [0xc600_0000, 0xc680_0000];
const OPEN_SURFACES_BYTES: u32 = 0x0100_0000;
/// The status page: "VDS1" (written last), then what `publish` says.
const STATUS_MAGIC: u32 = 0x3153_4456;
const PUBLISH_NS: u64 = 100_000_000;
/// Capability slots (supervisor.c, Display's block in `wire` and the
/// handset's touch wiring): Touch's endpoint, Storage's, this process's own
/// VSpace (to clean scanout on AArch32), and the Open Runtime's notification
/// (to wake it for a touch on its rows, handset).
const SLOT_TOUCH: u32 = 4;
const SLOT_STORAGE: u32 = 5;
const SLOT_VSPACE: u32 = 6;
const SLOT_OPEN_WAKE: u32 = 7;
/// Handset: the display engine's end-of-frame interrupt (DISP_OVL0's, GIC
/// 249), for putting a surface on the hardware layer between frames.
const SLOT_FRAME_IRQ: u32 = 8;
/// Optional isolated GPU service endpoint (Fogona --gpu-firmware, supervisor.c DISPLAY_SLOT_GPU).
const SLOT_GPU: u32 = 9;
/// What wakes this thread besides a request, on the notification the
/// supervisor binds to it: its timekeeper deadline, Touch's signal that a
/// report is in the ring, and the end of the display engine's frame (handset).
const TOUCH_SIGNAL: u32 = 1 << 26;
const FRAME_SIGNAL: u32 = 1 << 25;
/// DISP_OVL0's interrupt enable and status: bit 1, a frame completed.
const OVL_INTEN: usize = 0x004;
const OVL_INTSTA: usize = 0x008;
const OVL_FRAME_DONE: u32 = 1 << 1;
/// QEMU (AArch64): the Mac emulator's frame doorbell
/// (docs/design/doorbell-frame-signaling.md). `BELL_UART` is QEMU `virt`'s
/// second PL011 (0x09040000), whose characters go to a socket the Violet
/// Agent waits on instead of polling guest memory; `BELL_PARAM` is the page
/// (0x49005000, read-only) where the app says whether it gave QEMU that UART
/// this boot. The UART exists only then: without the word it is never touched
/// (an access to an absent device is a synchronous external abort).
#[cfg(frame_doorbell)]
const BELL_UART: usize = 0x0984_0000;
#[cfg(frame_doorbell)]
const BELL_PARAM: usize = 0x0984_1000;
/// PL011: data, line control (8 bits, FIFO on), interrupt mask, control (UART and TX on).
#[cfg(frame_doorbell)]
const UART_DR: usize = 0x000;
#[cfg(frame_doorbell)]
const UART_LCR_H: usize = 0x02c;
#[cfg(frame_doorbell)]
const UART_CR: usize = 0x030;
#[cfg(frame_doorbell)]
const UART_IMSC: usize = 0x038;

extern "C" {
    fn vspace_clean(cap: u32, start: usize, end: usize) -> i32;
    /// The supervisor's timekeeper (runtime/transport.c): whether it serves
    /// this process, and a signal `ms` from now on the bound notification.
    fn timekeeper_live() -> u32;
    fn timekeeper_arm_ms(ms: u32);
    fn worker_signal(cap: u32);
    fn irq_ack(cap: u32) -> i32;
}

mod font {
    include!(env!("VIOLET_GLYPHS_RS"));
    pub fn tables() -> (&'static [u8], &'static [[u8; 5]]) {
        (ALPHABET, GLYPHS)
    }
}

/// Touch's ring (services/touch/events.c): word 1 is "LIVE" once its
/// interrupt runs, word 2 counts reports; from word 4, four words a report.
/// On Fogona, word 260..263 ("RMT1") heads a 32-entry 14-word multi-touch ring.
const RING_LIVE: u32 = 0x4556_494c;
const RING_CAP: u32 = 64;
const MT_MAGIC: u32 = 0x3154_4d52;
const MT_CAP: u32 = 32;
const MT_HDR: usize = 260;
const MT_DATA: usize = 264;
const MT_WORDS: usize = 14;

struct Board {
    shm: shm_touch::ShmTouch,
    /// Reports of the ring read so far (None: not looked at yet).
    read: Option<u32>,
    /// Multi-touch snapshots of the ring read so far (Fogona).
    mt_read: Option<u32>,
    /// DISP_OVL0 as the bootloader left it, and the layer the Open
    /// Runtime's surface may use (planes.rs), in a `display_overlay` build
    /// where the engine is as expected; None: its rows are copied.
    engine: Option<(planes::Engine, usize)>,
    layer: Option<Rect>,
    /// The layers `probe` found left on over the Open Runtime's surface and
    /// turned off (a mask, for the status page).
    reclaimed: u32,
    /// The end-of-frame interrupt: asked for now; delivered and not yet
    /// acknowledged (the kernel holds it masked); how many came, and how many
    /// without a completed frame in OVL0's status.
    frame_wanted: bool,
    frame_masked: bool,
    frame_irqs: u32,
    frame_strays: u32,
    /// The M4U's fault registers (FAULT_ST1, FAULT_VA, FAULT_PA, INT_ID)
    /// before and after `probe` had a transparent pixel read an address
    /// outside its table, and that address.
    confined: [u32; 9],
    /// DISP_OVL0 is this process's to write: the supervisor says the M4U
    /// confines the display engine and larb0's display ports read so
    /// (planes::confined). Otherwise it is mapped read-only and never written.
    writable: bool,
    /// The status page: when it was written last, and how often.
    published_ns: u64,
    sequence: u32,
    /// Optional GPU BLIT_2D offload state (0 = unprobed, 1 = active, 2 = unavailable).
    gpu_state: u8,
    /// Whether Open surface 0/1 was written directly to DRAM by GPU DMA, and any RO cache rows
    /// that must be invalidated (`dc civac`) before Display CPU reads them.
    gpu_dma: [bool; 2],
    open_ro_stale: [Damage; 2],
    /// Moto G Play 2024: the rows of cached scanout Display touched since
    /// its cache was last swept over them (scanout_cache.rs).
    #[cfg(fogona_cached_scanout)]
    touched: scanout_cache::Touched,
    /// Fogona MDSS double-buffered page-flipping + zero-copy dual-pipe state:
    /// `fb_pending` holds `(buf, since_ticks, fc_arm, flush_bit)`.
    /// `zc_pending` holds `(open_buf, since_ticks, fc_arm)`.
    scanout_db: bool,
    fb_front: usize,
    fb_back: usize,
    fb_pending: Option<(usize, u32, u32, u32)>,
    fb_dirty: bool,
    fb_stale: [Damage; 2],
    alpha_clean_h: [u32; 2],
    /// Zero-copy MDSS dual-pipe (SSPP_VIG0 -> OPEN_SURFACE[0/1], SSPP_DMA0 -> alpha SCANOUT[0/1]).
    zc_ready: bool,
    zc_hw_active: bool,
    zc_target: Option<(Rect, usize)>,
    zc_dirty: bool,
    zc_pending: Option<(usize, u32, u32)>,
    zc_dma_want_h: u32,
    zc_dma_hw_h: u32,
    zc_flips: u32,
    gpu_blits: u32,
    fg_boot_layer0: u32,
    /// (9 Dec) The backlight Settings asked for last (percent, bits 0-7), whether this board
    /// drove the panel with it (bit 8: the G Pure's DCS 0x51; the G Play does not yet), and how
    /// often it was asked (bits 16-31): status word 443.
    lit: u32,
    /// (9 Dec) What the last backlight command came to on the G Play (`fg_dcs_brightness`).
    lit_dsi: u32,
    /// QEMU: the host armed the frame doorbell this boot (`bell_probe`).
    #[cfg(frame_doorbell)]
    bell: bool,
}

fn mdss_r32(addr: usize) -> u32 {
    unsafe { (addr as *const u32).read_volatile() }
}

fn mdss_w32(addr: usize, val: u32) {
    unsafe { (addr as *mut u32).write_volatile(val) };
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("dsb sy");
    }
}

/// The G Play's DSI0, 6G layout (Linux msm dsi.xml offsets + 4).
const FG_DSI_CTRL: usize = 0x004;
const FG_DSI_CMD_DMA_CTRL: usize = 0x03c;
const FG_DSI_DMA_BASE: usize = 0x048;
const FG_DSI_DMA_LEN: usize = 0x04c;
const FG_DSI_ACK_ERR_STATUS: usize = 0x068;
const FG_DSI_TRIG_CTRL: usize = 0x084;
const FG_DSI_TRIG_DMA: usize = 0x090;
/// Where the command packet stands: scanout 0 past its 720 x 1600 x 4 pixels (0x465000), still in
/// the 64 KiB window mapped to Display and in the MDSS's 1:1 read-only view (loader.c, apps-smmu CB3).
const FG_DSI_PACKET_OFF: usize = 0x46_8000;
/// The panels' brightest and dimmest levels (stock dtbo).
const FG_BL_MAX: u32 = 0x665;
const FG_BL_MIN: u32 = 9;

/// DCS 0x51 with `percent` of the panel's levels (0: dark), sent once; what it came to, for the
/// status page: the level (bits 0-11), bit 12 sent, bit 13 done (CMD_DMA_DONE seen), bits 16-31
/// the controller's ack/error status after it.
#[cfg(fogona_board)]
fn fg_dcs_brightness(percent: u32) -> u32 {
    let lvl = if percent == 0 { 0 } else { (FG_BL_MIN + (percent * (FG_BL_MAX - FG_BL_MIN) + 50) / 100).min(FG_BL_MAX) };
    // MSM's command format in memory: word count low and high, the data type (DCS long write
    // 0x39), then bit 7 the last packet and bit 6 a long one; the payload; 0xff to the word
    let w0 = 3 | (0x39 << 16) | (0xc0 << 24);
    let w1 = 0x51 | ((lvl >> 8) & 0xff) << 8 | (lvl & 0xff) << 16 | 0xff << 24;
    let packet = SCANOUT + FG_DSI_PACKET_OFF;
    unsafe {
        (packet as *mut u32).write_volatile(w0);
        ((packet + 4) as *mut u32).write_volatile(w1);
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("dsb sy");
    }
    let ctrl = mdss_r32(FG_DSI0 + FG_DSI_CTRL);
    let trig = mdss_r32(FG_DSI0 + FG_DSI_TRIG_CTRL);
    let dma = mdss_r32(FG_DSI0 + FG_DSI_CMD_DMA_CTRL);
    let ic = mdss_r32(FG_DSI0 + DSI_INT_CTRL);
    // the done flag cleared (it is written 1 to clear; the masks kept as they are)
    mdss_w32(FG_DSI0 + DSI_INT_CTRL, (ic & 0x0222_0202) | 1);
    // the command engine beside video, for this one transfer (dsi_host.c xfer_prepare)
    mdss_w32(FG_DSI0 + FG_DSI_CTRL, ctrl | (1 << 2) | 1);
    // triggered by software, never inside a frame (BLOCK_DMA_WITHIN_FRAME)
    mdss_w32(FG_DSI0 + FG_DSI_TRIG_CTRL, (trig & !7) | 4 | (1 << 12));
    // from memory, at high speed
    mdss_w32(FG_DSI0 + FG_DSI_CMD_DMA_CTRL, (dma & !(1 << 26)) | (1 << 28));
    mdss_w32(FG_DSI0 + FG_DSI_DMA_BASE, FG_SCANOUT_PA[0] + FG_DSI_PACKET_OFF as u32);
    mdss_w32(FG_DSI0 + FG_DSI_DMA_LEN, 8);
    mdss_w32(FG_DSI0 + FG_DSI_TRIG_DMA, 1);
    // done within two frames, or given up
    let mut done = false;
    for _ in 0..40_000 {
        if mdss_r32(FG_DSI0 + DSI_INT_CTRL) & 1 != 0 {
            done = true;
            break;
        }
        core::hint::spin_loop();
    }
    let ack = mdss_r32(FG_DSI0 + FG_DSI_ACK_ERR_STATUS);
    let ic2 = mdss_r32(FG_DSI0 + DSI_INT_CTRL);
    mdss_w32(FG_DSI0 + DSI_INT_CTRL, (ic2 & 0x0222_0202) | 1);
    // the controller as it was
    mdss_w32(FG_DSI0 + FG_DSI_CMD_DMA_CTRL, dma);
    mdss_w32(FG_DSI0 + FG_DSI_TRIG_CTRL, trig);
    mdss_w32(FG_DSI0 + FG_DSI_CTRL, ctrl);
    lvl & 0xfff | 1 << 12 | (done as u32) << 13 | (ack & 0xffff) << 16
}
#[cfg(not(fogona_board))]
fn fg_dcs_brightness(_percent: u32) -> u32 {
    0
}

fn fg_clear_stray_mdss_irqs() {
    mdss_w32(FG_MDP_TOP + MDP_INTR2_EN, 0);
    mdss_w32(FG_MDP_TOP + MDP_INTR2_CLEAR, 0xffff_ffff);
    mdss_w32(FG_MDP_TOP + MDP_HIST_INTR_EN, 0);
    mdss_w32(FG_MDP_TOP + MDP_HIST_INTR_CLEAR, 0xffff_ffff);
    mdss_w32(FG_INTF_1 + INTF_INTR_EN, 0);
    mdss_w32(FG_INTF_1 + INTF_INTR_CLEAR, 0xffff_ffff);
    mdss_w32(FG_DSI0 + DSI_ERR_INT_MASK0, 0xffff_ffff);
    let dsi_ic = mdss_r32(FG_DSI0 + DSI_INT_CTRL);
    mdss_w32(FG_DSI0 + DSI_INT_CTRL, (dsi_ic & !0xa22a_aa02) | (dsi_ic & 0x5711_5501));
}

fn fg_quiesce_all_mdss_irqs() {
    mdss_w32(FG_MDP_TOP + MDP_INTR_EN, 0);
    mdss_w32(FG_MDP_TOP + MDP_INTR_CLEAR, 0xffff_ffff);
    fg_clear_stray_mdss_irqs();
}

fn fg_program_pipe(base: usize, w: u32, h: u32, out_y: u32, addr: u32) {
    let sz = (h << 16) | w;
    mdss_w32(base + SSPP_SRC_SIZE, sz);
    mdss_w32(base + SSPP_SRC_IMG_SIZE, sz);
    mdss_w32(base + SSPP_SRC_XY, 0);
    mdss_w32(base + SSPP_OUT_SIZE, sz);
    mdss_w32(base + SSPP_OUT_XY, out_y << 16);
    mdss_w32(base + SSPP_SRC0_ADDR, addr);
    mdss_w32(base + SSPP_YSTRIDE0, w * 4);
    mdss_w32(base + SSPP_YSTRIDE1, 0);
    mdss_w32(base + SSPP_SW_PIX_EXT_C0_LR, 0);
    mdss_w32(base + SSPP_SW_PIX_EXT_C0_TB, 0);
    mdss_w32(base + SSPP_SW_PIX_EXT_C0_REQ, sz);
    mdss_w32(base + SSPP_SW_PIX_EXT_C1C2_LR, 0);
    mdss_w32(base + SSPP_SW_PIX_EXT_C1C2_TB, 0);
    mdss_w32(base + SSPP_SW_PIX_EXT_C1C2_REQ, sz);
    mdss_w32(base + SSPP_SW_PIX_EXT_C3_LR, 0);
    mdss_w32(base + SSPP_SW_PIX_EXT_C3_TB, 0);
    mdss_w32(base + SSPP_SW_PIX_EXT_C3_REQ, sz);
}

fn fg_setup_lm(stage1_alpha: bool) {
    mdss_w32(FG_LM_0 + LM_BLEND0_CONST_ALPHA, LM_BLEND_OPAQUE_ALPHA);
    mdss_w32(FG_LM_0 + LM_BLEND0_OP, LM_BLEND_OPAQUE_OP);
    mdss_w32(FG_LM_0 + LM_BLEND1_CONST_ALPHA, LM_BLEND_OPAQUE_ALPHA);
    mdss_w32(
        FG_LM_0 + LM_BLEND1_OP,
        if stage1_alpha { LM_BLEND_ALPHA_OP } else { LM_BLEND_OPAQUE_OP },
    );
}

fn fg_clear_layer_ext() {
    mdss_w32(FG_CTL_0 + CTL_LAYER_EXT0, 0);
    mdss_w32(FG_CTL_0 + CTL_LAYER_EXT1, 0);
    mdss_w32(FG_CTL_0 + CTL_LAYER_EXT2, 0);
    mdss_w32(FG_CTL_0 + CTL_LAYER_EXT3, 0);
}

/// Clean (and with `invalidate`, also invalidate) the data cache over
/// [a, end) by address, then wait for it. EL0 may (the kernel sets
/// SCTLR_EL1.UCI, CONFIG_AARCH64_USER_CACHE_ENABLE), on a read-only mapping
/// too: neither throws data away.
#[cfg(target_arch = "aarch64")]
unsafe fn dcache(mut a: usize, end: usize, invalidate: bool) {
    let ctr: u64;
    core::arch::asm!("mrs {0}, ctr_el0", out(reg) ctr);
    let line = 4usize << ((ctr >> 16) & 0xf);
    a &= !(line - 1);
    if invalidate {
        while a < end {
            core::arch::asm!("dc civac, {0}", in(reg) a);
            a += line;
        }
    } else {
        while a < end {
            core::arch::asm!("dc cvac, {0}", in(reg) a);
            a += line;
        }
    }
    core::arch::asm!("dsb sy");
}

/// The counter's time in ns (as `server::Board::now_ns`).
fn clock_ns() -> u64 {
    let (count, freq) = counter();
    (count / freq) * 1_000_000_000 + (count % freq) * 1_000_000_000 / freq
}

#[cfg(fogona_beam)]
fn intf(off: usize) -> u32 {
    unsafe { ((INTF + intf_beam::INTF_IN_PAGE + off) as *const u32).read_volatile() }
}

/// Moto G Play 2024: the beam (believed once it checked out), in static
/// memory rather than on Display's stack (Display is one thread).
#[cfg(fogona_beam)]
static mut SCAN: intf_beam::Scanner = intf_beam::Scanner::new();

#[cfg(fogona_beam)]
fn scan() -> &'static mut intf_beam::Scanner {
    unsafe { &mut *core::ptr::addr_of_mut!(SCAN) }
}

fn ovl(reg: usize) -> u32 {
    if cfg!(moto_board) {
        unsafe { ((OVL + reg) as *const u32).read_volatile() }
    } else {
        0
    }
}

#[cfg(frame_doorbell)]
impl Board {
    /// Arm the frame doorbell if the host asked for it this boot: the word
    /// `display::BELL_MAGIC` at the start of the parameter page (the app
    /// always writes it, 0 when QEMU has no second UART). The UART is set up
    /// to send (no interrupts: nothing is ever read from it).
    fn bell_probe(&mut self) {
        self.bell = unsafe { (BELL_PARAM as *const u32).read_volatile() } == display::BELL_MAGIC;
        if self.bell {
            let uart = |off: usize, v: u32| unsafe { ((BELL_UART + off) as *mut u32).write_volatile(v) };
            uart(UART_CR, 0);
            uart(UART_IMSC, 0);
            uart(UART_LCR_H, 0x70);
            uart(UART_CR, 0x101);
        }
    }
}

impl Board {
    fn fb_back_va(&self) -> usize {
        if FLIPS && self.scanout_db {
            SCANOUT_BUFFERS[self.fb_back & 1]
        } else {
            SCANOUT
        }
    }

    fn scanout_pending(&self) -> bool {
        self.fb_pending.is_some() || self.zc_pending.is_some()
    }

    fn ensure_gpu_active(&mut self) -> bool {
        if !cfg!(fogona_gpu) {
            return false;
        }
        if self.gpu_state == 0 {
            let rep = Message::new(0x01, 0x03, 0).call(SLOT_GPU); // OP_GET_PARAM(CHIP_ID)
            self.gpu_state = if rep.op == OK && rep.value == 0x0601_0001 { 1 } else { 2 };
        }
        self.gpu_state == 1
    }

    fn invalidate_open(&mut self, buf: usize, y0: u32, y1: u32) {
        #[cfg(target_arch = "aarch64")]
        if y0 < y1 {
            let idx = buf & 1;
            let want = Rect::new(0, y0, W, y1.min(scene::H));
            let mut hit = Damage::new();
            for piece in self.open_ro_stale[idx].rects() {
                let sub = piece.intersect(&want);
                if !sub.is_empty() {
                    hit.add(sub);
                }
            }
            if !hit.is_empty() {
                let surface = OPEN_SURFACE[idx];
                for piece in hit.rects() {
                    self.open_ro_stale[idx].subtract(*piece);
                    let a = surface + (piece.y0 * W) as usize * 4;
                    let end = surface + (piece.y1 * W) as usize * 4;
                    unsafe { dcache(a, end, true); }
                }
            }
        }
        let _ = (buf, y0, y1);
    }

    fn hw_flip_done(&self, _since: u32, fc_arm: u32, fbit: u32, from_irq: bool) -> bool {
        let fc_now = mdss_r32(FG_INTF_1 + INTF_FRAME_COUNT);
        let flush_reg = mdss_r32(FG_CTL_0 + CTL_FLUSH);
        (flush_reg & fbit) == 0 && (from_irq || fc_now != fc_arm)
    }

    fn retire_fb_flip(&mut self, from_irq: bool) -> bool {
        if !self.scanout_double_buffered() {
            return false;
        }
        let mut fb_retired = false;
        if let Some((buf, since, fc_arm, fbit)) = self.fb_pending {
            if self.hw_flip_done(since, fc_arm, fbit, from_irq) {
                self.fb_pending = None;
                self.fb_front = buf;
                self.fb_back = 1 - buf;
                fb_retired = true;
            }
        }
        if let Some((0xff, since, fc_arm)) = self.zc_pending {
            if self.hw_flip_done(since, fc_arm, CTL_FLUSH_VIG0, from_irq) {
                self.zc_pending = None;
            }
        }
        fb_retired
    }

    fn retire_zc_flip(&mut self, from_irq: bool) -> Option<usize> {
        if !self.scanout_double_buffered() {
            return None;
        }
        let (open_buf, since, fc_arm) = self.zc_pending?;
        if self.hw_flip_done(since, fc_arm, CTL_FLUSH_VIG0, from_irq) {
            self.zc_pending = None;
            return Some(open_buf);
        }
        None
    }

    fn zero_fb_rows(&mut self, fb: usize, y0: u32, y1: u32) {
        if y0 >= y1 {
            return;
        }
        let base = SCANOUT_BUFFERS[fb & 1];
        let start = (y0 * W) as usize;
        let len = ((y1.min(scene::H) - y0) * W) as usize;
        let dst = unsafe { core::slice::from_raw_parts_mut((base as *mut u32).add(start), len) };
        blit::fill(dst, 0x0000_0000);
    }

    fn sync_fb_back(&mut self, max_h: u32) {
        let (front, back) = (self.fb_front & 1, self.fb_back & 1);
        let max_h = max_h.min(scene::H);
        let region = Rect::new(0, 0, W, max_h);
        if self.zc_target.is_some() {
            let copy_limit = self.alpha_clean_h[front].min(max_h);
            if max_h > copy_limit {
                // `fb_front` was not maintained transparent past `copy_limit` (e.g. Lock/Prompt
                // or earlier shrunk DMA0 window): zero stale rows on `fb_back` instead of copying,
                // and mark them stale on `fb_front` so `fb_front` syncs when it later becomes back.
                let clear_y0 = planes::alpha_clear_start(trusted::BAND_H, copy_limit, self.alpha_clean_h[back], self.fb_dirty);
                if clear_y0 < max_h {
                    let clear_r = Rect::new(0, clear_y0, W, max_h);
                    self.zero_fb_rows(back, clear_y0, max_h);
                    self.fb_stale[back].subtract(clear_r);
                    self.fb_stale[front].add(clear_r);
                }
            }
            let back_clean = self.alpha_clean_h[back];
            if back_clean < copy_limit {
                // This buffer previously held opaque Lock/Prompt UI (or a smaller DMA0 height)
                // up to `back_clean`: pull clean transparent rows from `fb_front` before flipping.
                let dirty_y0 = back_clean.max(trusted::BAND_H.min(copy_limit));
                if dirty_y0 < copy_limit {
                    self.fb_stale[back].add(Rect::new(0, dirty_y0, W, copy_limit));
                }
            }
            let copy_rect = Rect::new(0, 0, W, copy_limit);
            let mut want_sync = Damage::new();
            for piece in self.fb_stale[back].rects() {
                let hit = piece.intersect(&copy_rect);
                if !hit.is_empty() {
                    want_sync.add(hit);
                }
            }
            self.fb_stale[back].subtract(copy_rect);
            for piece in want_sync.rects() {
                self.copy_fb_rect(front, back, *piece);
            }
            self.alpha_clean_h[back] = max_h;
            return;
        }
        let mut sync = Damage::new();
        for piece in self.fb_stale[back].rects() {
            let hit = piece.intersect(&region);
            if !hit.is_empty() {
                sync.add(hit);
            }
        }
        self.fb_stale[back].subtract(region);
        for piece in sync.rects() {
            self.copy_fb_rect(front, back, *piece);
        }
    }

    fn copy_fb_rect(&mut self, src_fb: usize, dst_fb: usize, r: Rect) {
        if r.is_empty() {
            return;
        }
        let h = r.y1 - r.y0;
        if r.x0 == 0 && r.x1 == W && h >= 1 && self.ensure_gpu_active() {
            // OP_BLIT_2D(BLIT_SCANOUT_COPY = 4): key = src_fb, arg = (y0 << 16) | h
            // Avoids slow uncached CPU reads from SCANOUT_BUFFERS[src_fb] for any full-width strip.
            let rep = Message::new(0x10, src_fb as u32, 4).with_arg((r.y0 << 16) | h).call(SLOT_GPU);
            if rep.op == OK {
                self.gpu_blits = self.gpu_blits.wrapping_add(1);
                return;
            }
        }
        let n = (r.x1 - r.x0) as usize;
        let src_base = SCANOUT_BUFFERS[src_fb & 1];
        let dst_base = SCANOUT_BUFFERS[dst_fb & 1];
        for y in r.y0..r.y1 {
            let at = (y * W + r.x0) as usize * 4;
            let (src, dst) = ((src_base + at) as *const u32, (dst_base + at) as *mut u32);
            #[cfg(target_arch = "arm")]
            unsafe {
                blit::copy(core::slice::from_raw_parts_mut(dst, n), core::slice::from_raw_parts(src, n));
            }
            #[cfg(not(target_arch = "arm"))]
            unsafe {
                copy64(dst, src, n);
            }
        }
    }

    /// The engine, read once at start; a layer for the Open Runtime only in
    /// a `display_overlay` build on the AArch64 handset.
    /// A layer an earlier Display left on over the Open Runtime's surface (the
    /// supervisor restarts every process and leaves the engine as it was) is
    /// turned off first, before anything is drawn: it would show the surface
    /// over the lock screen and the prompts.
    fn probe(&mut self) {
        if ring(1) == RING_LIVE {
            self.read = Some(ring(2));
            if ring(MT_HDR) == MT_MAGIC {
                self.mt_read = Some(ring(MT_HDR + 1));
            }
        }
        if cfg!(fogona_board) {
            self.probe_fogona();
            return;
        }
        if !cfg!(moto_board) {
            return;
        }
        // Start at 100% brightness on boot (DCS 0x51 = 0x666).
        self.set_brightness(100);
        let mut e = planes::Engine::read(&mut |r| ovl(r));
        if cfg!(all(display_overlay, target_arch = "aarch64")) {
            let record = |i: usize| unsafe { ((M4U_RECORD + 4 * i) as *const u32).read_volatile() };
            let larb = |n: usize| unsafe { ((LARB0 + 0x380 + 4 * n) as *const u32).read_volatile() };
            self.writable = planes::confined([record(0), record(1), record(2)], [larb(0), larb(1), larb(2), larb(3)]);
            // Not confined: DISP_OVL0 is read-only here, and the rows are copied.
            if !self.writable {
                return;
            }
            let (after, writes) = e.reclaim(OPEN_SURFACE_PA[0], OPEN_SURFACES_BYTES);
            self.reclaimed = e.left_on(OPEN_SURFACE_PA[0], OPEN_SURFACES_BYTES);
            for &(reg, value) in writes.iter() {
                unsafe { ((OVL + reg) as *mut u32).write_volatile(value) };
            }
            #[cfg(target_arch = "aarch64")]
            unsafe {
                core::arch::asm!("dsb sy");
            }
            e = after;
            self.engine = e.free_layer(SCANOUT_PA, W, scene::H).map(|n| (e, n));
            unsafe {
                // The end-of-frame interrupt only when asked for (want_frame_done).
                ((OVL + OVL_INTEN) as *mut u32).write_volatile(0);
                ((OVL + OVL_INTSTA) as *mut u32).write_volatile(0);
            }
            if let Some((e, n)) = self.engine {
                self.probe_confinement(&e, n);
            }
        }
    }

    /// Verify bootloader-initialized SM6225 DPU v6.10.0 (`INTF_1` + `SSPP_VIG0`),
    /// preserve ABL's working 60 Hz panel/DSI0 timings untouched, quiesce MDSS IRQs
    /// while GIC is masked, enable double-buffered `SCANOUT[0/1]` page flips driven
    /// by INTID 218 VSync IRQs, and when `apps-smmu` CB3 is verified confined RO to
    /// `SCANOUT[0/1]` + `OPEN_SURFACE[0/1]`, pre-configure `SSPP_DMA0` + `LM_0` for
    /// zero-copy dual-pipe composition (`VIG0` = app `72..1600`, `DMA0` = band `0..72`).
    fn probe_fogona(&mut self) {
        if !cfg!(fogona_board) {
            return;
        }
        let ver = mdss_r32(FG_MDSS_HW);
        let active = mdss_r32(FG_CTL_0 + CTL_INTF_ACTIVE);
        let master = mdss_r32(FG_CTL_0 + CTL_INTF_MASTER);
        let timing_en = mdss_r32(FG_INTF_1 + INTF_TIMING_EN);
        if ver == 0 || ver == 0xffff_ffff || (active & CTL_INTF1_BIT) == 0 || (master & CTL_INTF1_BIT) == 0 || (timing_en & 1) == 0 {
            return;
        }
        // the counters on before anything waits on them (the supervisor turns them on at boot;
        // a frame count that never moved would hold every wait for a flip to its 25 ms limit)
        if mdss_r32(FG_INTF_1 + INTF_FRAME_LINE_COUNT_EN) & 3 != 3 {
            mdss_w32(FG_INTF_1 + INTF_FRAME_LINE_COUNT_EN, 3);
        }
        // With the beam (the default: image/packages/build.py `fogona_beam`) one scanout
        // buffer as the boot loader set it up, written behind the scan line: no flips, no layer.
        if cfg!(fogona_beam) {
            return;
        }
        let cur_addr = mdss_r32(FG_VIG0 + SSPP_SRC0_ADDR);
        let cur_open = (cur_addr & 0xff00_0000) == 0xd600_0000;
        if cur_addr != FG_SCANOUT_PA[0] && cur_addr != FG_SCANOUT_PA[1] && !cur_open {
            return;
        }
        let boot_layer0 = mdss_r32(FG_CTL_0 + CTL_LAYER_0);
        // Strip any DMA0 stage left over from an earlier warm restart so single-pipe
        // mode always restores ABL's clean VIG0-only mixer state.
        let single_layer0 = if (boot_layer0 & (7 << 18)) != 0 || (boot_layer0 & 7) == 0 {
            (1 << 24) | (2 << 0)
        } else {
            boot_layer0
        };
        self.fg_boot_layer0 = single_layer0;

        let pipe_act = mdss_r32(FG_CTL_0 + CTL_FETCH_PIPE_ACTIVE);
        if cur_addr != FG_SCANOUT_PA[0] || (pipe_act & CTL_FETCH_DMA0) != 0 {
            fg_program_pipe(FG_VIG0, W, scene::H, 0, FG_SCANOUT_PA[0]);
            fg_setup_lm(false);
            mdss_w32(FG_CTL_0 + CTL_LAYER_0, single_layer0);
            fg_clear_layer_ext();
            mdss_w32(FG_CTL_0 + CTL_FETCH_PIPE_ACTIVE, CTL_FETCH_VIG0);
            mdss_w32(
                FG_CTL_0 + CTL_FLUSH,
                CTL_FLUSH_VIG0 | CTL_FLUSH_DMA0 | CTL_FLUSH_LM0 | CTL_FLUSH_CTL,
            );
            let fc0 = mdss_r32(FG_INTF_1 + INTF_FRAME_COUNT);
            let start = self.ticks();
            let limit = 25 * self.ticks_per_ms().max(1);
            while mdss_r32(FG_INTF_1 + INTF_FRAME_COUNT) == fc0 && self.ticks().wrapping_sub(start) < limit {}
        }

        // Mask/clear all MDSS/INTF/DSI sub-sources before any GIC IRQ unmask.
        fg_quiesce_all_mdss_irqs();
        self.writable = true;
        self.scanout_db = true;
        self.fb_front = 0;
        self.fb_back = 1;
        self.fb_pending = None;
        self.fb_dirty = false;
        self.fb_stale[0].clear();
        self.fb_stale[1].clear();
        self.fb_stale[1].add(SCREEN);
        self.alpha_clean_h = [0; 2];
        self.zc_hw_active = false;
        self.zc_target = None;
        self.zc_dirty = false;
        self.zc_pending = None;
        self.zc_dma_want_h = trusted::BAND_H;
        self.zc_dma_hw_h = 0;

        // Verify apps-smmu CB3 Stage-1 RO confinement before enabling zero-copy VIG0->OPEN_SURFACE.
        // Mask CBn_FSR to actual fault bits (0xc000_01fe); bit 10 (0x400) is RO AArch64 FORMAT.
        let cb3_sctlr = mdss_r32(FG_SMMU_CB3 + 0x00);
        let cb3_ttbr0_lo = mdss_r32(FG_SMMU_CB3 + 0x20);
        let cb3_fsr = mdss_r32(FG_SMMU_CB3 + 0x58) & 0xc000_01fe;
        let qseed_op = mdss_r32(FG_VIG0 + VIG0_QSEED3_OP_MODE);
        let cb3_confined = (cb3_sctlr & 1) == 1
            && (cb3_ttbr0_lo & 0xffff_f000) == FG_SMMU_CB3_L1_PA
            && cb3_fsr == 0
            && (qseed_op & 1) == 0;
        if cb3_confined {
            // Mirror VIG0 clock-force bit (bit 0) onto DMA0 (bit 8) if set.
            let clk1 = mdss_r32(FG_MDP_TOP + MDP_CLK_CTRL1);
            if (clk1 & 1) != 0 && (clk1 & (1 << 8)) == 0 {
                mdss_w32(FG_MDP_TOP + MDP_CLK_CTRL1, clk1 | (1 << 8));
            }
            // Pre-initialize unstaged SSPP_DMA0 format (with SRCC3_EN bit 8 for ARGB8888 alpha),
            // QoS, and CDP mirroring live VIG0.
            let fmt = mdss_r32(FG_VIG0 + SSPP_SRC_FORMAT);
            let unpack = mdss_r32(FG_VIG0 + SSPP_UNPACK_PATTERN);
            let op_mode = mdss_r32(FG_VIG0 + SSPP_OP_MODE);
            let danger = mdss_r32(FG_VIG0 + SSPP_DANGER_LUT);
            let safe = mdss_r32(FG_VIG0 + SSPP_SAFE_LUT);
            let creq0 = mdss_r32(FG_VIG0 + SSPP_CREQ_LUT0);
            let creq1 = mdss_r32(FG_VIG0 + SSPP_CREQ_LUT1);
            let qos_ctrl = mdss_r32(FG_VIG0 + SSPP_QOS_CTRL);
            let cdp = mdss_r32(FG_VIG0 + SSPP_CDP_CNTL);

            mdss_w32(FG_DMA0 + SSPP_SRC_FORMAT, (if fmt != 0 { fmt } else { 0x0002_36ff }) | (1 << 8));
            mdss_w32(FG_DMA0 + SSPP_UNPACK_PATTERN, if unpack != 0 { unpack } else { 0x0302_0001 });
            mdss_w32(FG_DMA0 + SSPP_OP_MODE, op_mode & 0x8000_0000);
            mdss_w32(FG_DMA0 + SSPP_DECIMATION, 0);
            mdss_w32(FG_DMA0 + SSPP_UBWC_ERR, 0x8000_0000);
            mdss_w32(FG_DMA0 + SSPP_DANGER_LUT, if danger != 0 { danger } else { 0x0000_ffff });
            mdss_w32(FG_DMA0 + SSPP_SAFE_LUT, if safe != 0 { safe } else { 0x0000_fff0 });
            mdss_w32(FG_DMA0 + SSPP_CREQ_LUT0, if creq0 != 0 { creq0 } else { 0x0011_2222 });
            mdss_w32(FG_DMA0 + SSPP_CREQ_LUT1, if creq1 != 0 { creq1 } else { 0x2233_5777 });
            mdss_w32(FG_DMA0 + SSPP_QOS_CTRL, if qos_ctrl != 0 { qos_ctrl } else { 0x0001_0001 });
            if cdp != 0 {
                mdss_w32(FG_DMA0 + SSPP_CDP_CNTL, cdp);
            }
            self.zc_ready = true;
        }
    }

    /// Have the free layer read one transparent pixel at PROBE_ADDRESS, the
    /// first page of the kernel's memory, for two of the panel's frames: with
    /// the M4U confining the display (supervisor.c display_iommu) that is a
    /// translation fault and the pixel comes from its zeroed page; without,
    /// it is read. The M4U's fault registers before and after go on the
    /// status page.
    fn probe_confinement(&mut self, e: &planes::Engine, n: usize) {
        const PROBE_ADDRESS: u32 = 0x4000_0000;
        let m4u = |r: usize| unsafe { ((M4U + r) as *const u32).read_volatile() };
        let faults = |c: &mut [u32]| {
            for (i, r) in [0x134, 0x13c, 0x140, 0x150].into_iter().enumerate() {
                c[i] = m4u(r);
            }
        };
        let mut c = [0u32; 9];
        faults(&mut c[..4]);
        let write = |p: planes::Program| {
            for &(reg, value) in p.iter() {
                unsafe { ((OVL + reg) as *mut u32).write_volatile(value) };
            }
            #[cfg(target_arch = "aarch64")]
            unsafe {
                core::arch::asm!("dsb sy");
            }
        };
        write(e.probe(n, PROBE_ADDRESS, ovl(planes::ovl::SRC_CON)));
        let (start, freq) = counter();
        while counter().0.wrapping_sub(start) < freq / 25 {}
        write(e.program(n, None, 0, ovl(planes::ovl::SRC_CON)));
        faults(&mut c[4..8]);
        c[8] = PROBE_ADDRESS;
        self.confined = c;
    }

    /// The status page for USB Diagnostics, at most every PUBLISH_NS:
    /// the frame budget record, the layer, and the display engine's
    /// registers as they read now.
    fn publish(&mut self, d: &server::Display, now: u64) {
        if !(cfg!(moto_board) || cfg!(fogona_board))
            || (self.published_ns != 0 && now.wrapping_sub(self.published_ns) < PUBLISH_NS)
        {
            return;
        }
        self.published_ns = now;
        self.sequence = self.sequence.wrapping_add(1);
        let page = STATUS as *mut u32;
        let put = |i: usize, v: u32| unsafe { page.add(i).write_volatile(v) };
        put(0, 0);
        put(1, self.sequence);
        let n = self.engine.map_or(0, |(_, n)| n as u32);
        put(
            2,
            cfg!(display_overlay) as u32
                | ((self.engine.is_some() || self.zc_ready) as u32) << 1
                | (self.layer.is_some() as u32) << 2
                | (self.writable as u32) << 3
                | (self.scanout_db as u32) << 4
                | (self.frame_wanted as u32) << 5
                | (self.frame_masked as u32) << 6
                | (self.zc_hw_active as u32) << 7
                | n << 8
                | self.reclaimed << 16,
        );
        put(3, self.layer.map_or(0, |r| r.y0 << 16 | r.y1));
        put(4, d.comp.layer_frames);
        // Words 13-15 (after the budget record's eight): flips at the end of a
        // frame and late ones, the interrupts and the stray ones, the front surface.
        put(13, d.comp.flips & 0xffff | d.comp.late_flips << 16);
        put(14, self.frame_irqs & 0xffff | self.frame_strays << 16);
        let (front_w, pend_w, back_w) = if FLIPS && self.scanout_db {
            (
                (self.fb_front & 0xff) as u32,
                self.fb_pending.map_or(0xff, |(b, _, _, _)| b as u32 & 0xff),
                (self.fb_back & 0xff) as u32,
            )
        } else {
            (
                d.comp.front.map_or(0xff, |b| b as u32),
                d.comp.pending.map_or(0xff, |(b, _)| b as u32),
                0,
            )
        };
        put(15, front_w | (pend_w << 8) | (back_w << 16));
        // Words 432-440: the confinement probe (`probe_confinement`).
        for (i, w) in self.confined.iter().enumerate() {
            put(432 + i, *w);
        }
        // Words 441-442: Fogona zero-copy VSync flips and GPU 2D blit count.
        put(441, self.zc_flips);
        put(442, self.gpu_blits);
        // Word 443: the backlight asked for (`set_brightness`).
        put(443, self.lit);
        // Word 444: the G Play's last backlight command: its level, done, the panel's ack/error.
        put(444, self.lit_dsi);
        // Words 445-447: what the beam did to writes (display.rs BEAM_NONE, BEAM_LATE, BEAM_FORCED)
        {
            use core::sync::atomic::Ordering::Relaxed;
            put(445, display::BEAM_NONE.load(Relaxed));
            put(446, display::BEAM_LATE.load(Relaxed));
            put(447, display::BEAM_FORCED.load(Relaxed));
            #[cfg(fogona_beam)]
            put(448, scan().code());
            #[cfg(fogona_beam)]
            #[cfg(fogona_beam)]
            put(449, scan().regs.count_en << 16 | (mdss_r32(FG_INTF_1 + INTF_FRAME_LINE_COUNT_EN) & 0xffff));
        }
        for (i, w) in d.comp.budget.words().iter().enumerate() {
            put(5 + i, *w);
        }
        if cfg!(moto_board) {
            let larb = |r: usize| unsafe { ((LARB0 + r) as *const u32).read_volatile() };
            // Words 16-143 DISP_OVL0 0x000-0x1ff, 144-175 0xf40-0xfbf (the
            // layers' addresses), 176-239 0x200-0x2ff (its debug state), 240-255
            // larb0 0x000-0x03f, 256-271 larb0 0x380-0x3bf (its ports' IOMMU bits).
            for i in 0..128 {
                put(16 + i, ovl(4 * i));
            }
            for i in 0..32 {
                put(144 + i, ovl(0xf40 + 4 * i));
            }
            for i in 0..64 {
                put(176 + i, ovl(0x200 + 4 * i));
            }
            for i in 0..16 {
                put(240 + i, larb(4 * i));
                put(256 + i, larb(0x380 + 4 * i));
            }
            // Words 272-335 the M4U's 0x000-0x0ff, 336-367 its 0x100-0x17f.
            let m4u = |r: usize| unsafe { ((M4U + r) as *const u32).read_volatile() };
            for i in 0..64 {
                put(272 + i, m4u(4 * i));
            }
            for i in 0..32 {
                put(336 + i, m4u(0x100 + 4 * i));
            }
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        put(0, STATUS_MAGIC);
    }
}

fn ring(i: usize) -> u32 {
    if cfg!(any(moto_board, fogona_board)) {
        unsafe { (RING as *const u32).add(i).read_volatile() }
    } else {
        0
    }
}

fn decode_multi_words(words: &[u32; MT_WORDS]) -> Option<server::TouchSample> {
    if words[0] & 1 == 0 {
        return None;
    }
    let count = ((words[0] >> 4) & 0xf) as usize;
    let count = count.min(TOUCH_SLOTS);
    let mut slots = [server::TouchSlot::default(); TOUCH_SLOTS];
    for i in 0..count {
        let w0 = words[2 + 2 * i];
        let w1 = words[3 + 2 * i];
        slots[i] = server::TouchSlot {
            id: (w1 & 0xff) as u8,
            x: (w0 & 0xffff) as i32,
            y: ((w0 >> 16) & 0xffff) as i32,
            down: ((w1 >> 8) & 0xff) != 0,
            ev: ((w1 >> 16) & 0xff) as u8,
            p: ((w1 >> 24) & 0xff) as u8,
        };
    }
    Some(server::TouchSample {
        x: (words[1] & 0xffff) as i32,
        y: ((words[1] >> 16) & 0xffff) as i32,
        down: (words[0] & 2) != 0,
        any_down: (words[0] & 4) != 0,
        primary_id: ((words[0] >> 8) & 0xf) as u8,
        count,
        slots,
    })
}

/// The counter (64 bits) and its rate.
fn counter() -> (u64, u64) {
    let (count, freq): (u64, u64);
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("isb; mrs {0}, cntvct_el0", out(reg) count);
        core::arch::asm!("mrs {0}, cntfrq_el0", out(reg) freq);
    }
    #[cfg(target_arch = "arm")]
    unsafe {
        let (lo, hi, f): (u32, u32, u32);
        core::arch::asm!("isb; mrrc p15, 1, {0}, {1}, c14", out(reg) lo, out(reg) hi);
        core::arch::asm!("mrc p15, 0, {0}, c14, c0, 0", out(reg) f);
        count = (hi as u64) << 32 | lo as u64;
        freq = f as u64;
    }
    (count, freq.max(1))
}

/// Copy `n` pixels, 32 bytes a pass (as runtime/open/sel4.c `open_copy`).
#[cfg(target_arch = "aarch64")]
unsafe fn copy64(mut dst: *mut u32, mut src: *const u32, mut n: usize) {
    // Both surfaces start on page boundaries and use the same row offset.
    // Align the pair transfers even when a dirty rectangle starts partway
    // through a row (fogona scanout was Device memory, which needs it; built
    // without FOGONA_CACHED_SCANOUT it still is).
    while n != 0 && (dst as usize & 15) != 0 {
        dst.write_volatile(src.read_volatile());
        dst = dst.add(1);
        src = src.add(1);
        n -= 1;
    }
    let blocks = n / 8;
    if blocks > 0 {
        core::arch::asm!(
            "1:",
            "prfm pldl1keep, [{s}, #256]",
            "ldp {a}, {b}, [{s}], #16",
            "ldp {c}, {d}, [{s}], #16",
            "stp {a}, {b}, [{t}], #16",
            "stp {c}, {d}, [{t}], #16",
            "subs {k}, {k}, #1",
            "b.ne 1b",
            s = inout(reg) src,
            t = inout(reg) dst,
            k = inout(reg) blocks => _,
            a = out(reg) _, b = out(reg) _, c = out(reg) _, d = out(reg) _,
            options(nostack),
        );
    }
    for _ in 0..n % 8 {
        dst.write_volatile(src.read_volatile());
        dst = dst.add(1);
        src = src.add(1);
    }
}

impl Hardware for Board {
    fn classic_row(&mut self, client: u32, y: usize, out: &mut [u32; CLASSIC_W]) {
        // The app may be drawing: read each pixel once, as it is now.
        let row = (SURFACES + (client as usize - 1) * SURFACE_STEP + y * CLASSIC_W * 4) as *const u32;
        for (x, p) in out.iter_mut().enumerate() {
            *p = unsafe { row.add(x).read_volatile() };
        }
    }
    fn scanout(&mut self) -> &mut [u32] {
        unsafe { core::slice::from_raw_parts_mut(self.fb_back_va() as *mut u32, PIXELS + TAIL_WORDS) }
    }
    fn scanout_row(&mut self, y: usize) -> &[u32] {
        let base = if self.scanout_double_buffered() { SCANOUT_BUFFERS[self.fb_front] } else { SCANOUT };
        let row = (base as *const u32).wrapping_add(y * W as usize);
        unsafe { core::slice::from_raw_parts(row, W as usize) }
    }
    fn ticks(&mut self) -> u32 {
        unsafe { ticks() }
    }
    fn ticks_per_ms(&mut self) -> u32 {
        unsafe { ticks_per_ms }
    }
    fn open_rows(&mut self, buf: usize, r: Rect) {
        self.invalidate_open(buf, r.y0, r.y1);
        let n = (r.x1 - r.x0) as usize;
        let surface = OPEN_SURFACE[buf & 1];
        let dst_base = self.fb_back_va();
        for y in r.y0..r.y1 {
            let at = (y * W + r.x0) as usize * 4;
            let (src, dst) = ((surface + at) as *const u32, (dst_base + at) as *mut u32);
            // NEON on AArch32 (blit.rs), and
            // 32 bytes a pass with load/store pairs on AArch64.
            #[cfg(target_arch = "arm")]
            unsafe {
                blit::copy(core::slice::from_raw_parts_mut(dst, n), core::slice::from_raw_parts(src, n));
            }
            #[cfg(not(target_arch = "arm"))]
            unsafe {
                copy64(dst, src, n);
            }
        }
    }
    fn set_open_gpu_dma(&mut self, buf: usize, gpu_dma: bool) {
        let idx = buf & 1;
        self.gpu_dma[idx] = gpu_dma;
        if gpu_dma {
            self.open_ro_stale[idx].add(SCREEN);
        }
    }
    fn open_surface(&mut self, buf: usize) -> Option<&[u32]> {
        self.open_surface_rows(buf, 0, scene::H)
    }
    fn open_surface_rows(&mut self, buf: usize, y0: u32, y1: u32) -> Option<&[u32]> {
        self.invalidate_open(buf, y0, y1);
        Some(unsafe { core::slice::from_raw_parts(OPEN_SURFACE[buf & 1] as *const u32, PIXELS) })
    }
    fn put_row(&mut self, y: u32, x0: u32, px: &[u32]) {
        // 32 bytes a pass, stores aligned (copy64: Device memory needs it).
        if y >= scene::H || x0 >= W || px.len() > (W - x0) as usize {
            return;
        }
        // (the buffer written next: with page-flipped scanout, not the one shown)
        let dst = (self.fb_back_va() + (y * W + x0) as usize * 4) as *mut u32;
        #[cfg(target_arch = "arm")]
        unsafe {
            blit::copy(core::slice::from_raw_parts_mut(dst, px.len()), px);
        }
        #[cfg(not(target_arch = "arm"))]
        unsafe {
            copy64(dst, px.as_ptr(), px.len());
        }
    }
    fn blit_open(&mut self, buf: usize, r: Rect) -> bool {
        if !self.ensure_gpu_active() || r.x0 != 0 || r.x1 != W || r.y0 >= r.y1 || (r.y1 - r.y0) < 64 {
            return false;
        }
        let idx = buf & 1;
        if !self.gpu_dma[idx] {
            #[cfg(target_arch = "aarch64")]
            {
                let surface = OPEN_SURFACE[idx];
                let (mut a, end) = (surface + (r.y0 * W) as usize * 4, surface + (r.y1 * W) as usize * 4);
                unsafe {
                    let ctr: u64;
                    core::arch::asm!("mrs {0}, ctr_el0", out(reg) ctr);
                    let line = 4usize << ((ctr >> 16) & 0xf);
                    a &= !(line - 1);
                    while a < end {
                        core::arch::asm!("dc cvac, {0}", in(reg) a);
                        a += line;
                    }
                    core::arch::asm!("dsb sy");
                }
            }
        }
        let h = r.y1 - r.y0;
        let target = if FLIPS && self.scanout_db && (self.fb_back & 1) == 1 { 3 } else { 2 };
        let rep = Message::new(0x10, idx as u32, target).with_arg((r.y0 << 16) | h).call(SLOT_GPU);
        let ok = rep.op == OK;
        if ok {
            self.gpu_blits = self.gpu_blits.wrapping_add(1);
        }
        // Cached scanout: the GPU wrote these rows in memory behind this
        // cache (the call returns once its fence passed). Lines it may still
        // hold of them, strays next to rows it drew, go now: read back they
        // would be stale, and written back over the GPU's pixels.
        #[cfg(all(fogona_cached_scanout, target_arch = "aarch64"))]
        if ok {
            for (s0, s1) in self.touched.swept(r.y0, r.y1) {
                unsafe { dcache(SCANOUT + (s0 * W) as usize * 4, SCANOUT + (s1 * W) as usize * 4, true) };
            }
        }
        ok
    }
    fn clean(&mut self, y0: u32, y1: u32) {
        // Moto G Play 2024, scanout cached: the rows to memory, where the
        // display engine reads them, and out of this cache (the GPU writes
        // the same memory behind it: scanout_cache.rs). (The tail words, the
        // QEMU viewer's record and the budget, nothing reads here: they may
        // stay in the cache.)
        #[cfg(fogona_cached_scanout)]
        if y0 < y1 {
            #[cfg(target_arch = "aarch64")]
            unsafe {
                dcache(SCANOUT + (y0 * W) as usize * 4, SCANOUT + (y1.min(scene::H) * W) as usize * 4, true);
            }
            self.touched.add(y0, y1);
        }
        // QEMU models no cache: its viewer reads guest memory as written.
        if !cfg!(moto_board) {
            return;
        }
        let (mut a, end) = (SCANOUT + (y0 * W) as usize * 4, SCANOUT + (y1 * W) as usize * 4);
        #[cfg(target_arch = "aarch64")]
        unsafe {
            // EL0 may clean by address (the kernel sets SCTLR_EL1.UCI,
            // CONFIG_AARCH64_USER_CACHE_ENABLE): no system call a line.
            let ctr: u64;
            core::arch::asm!("mrs {0}, ctr_el0", out(reg) ctr);
            let line = 4usize << ((ctr >> 16) & 0xf);
            a &= !(line - 1);
            while a < end {
                core::arch::asm!("dc cvac, {0}", in(reg) a);
                a += line;
            }
            core::arch::asm!("dsb sy");
        }
        #[cfg(not(target_arch = "aarch64"))]
        while a < end {
            // One 64 KiB frame at a time (the kernel refuses a range across one).
            let next = ((a & !0xffff) + 0x10000).min(end);
            unsafe { vspace_clean(SLOT_VSPACE, a, next) };
            a = next;
        }
    }
    #[cfg(frame_doorbell)]
    fn doorbell_armed(&self) -> bool {
        self.bell
    }
    #[cfg(frame_doorbell)]
    fn ring_doorbell(&mut self) {
        // The record (normal memory) before the UART store (device memory):
        // a host woken by the byte reads it whole, under TCG or HVF alike.
        // One store: no FR read (each MMIO access is a trap), and a full
        // FIFO drops the byte, which is harmless (a ring is pending then).
        unsafe {
            core::arch::asm!("dmb oshst", options(nostack, preserves_flags));
            ((BELL_UART + UART_DR) as *mut u32).write_volatile(b'F' as u32);
        }
    }
    fn glyph(&self, c: u8) -> Option<[u8; 5]> {
        let (alphabet, glyphs) = font::tables();
        alphabet.iter().position(|&a| a == c).and_then(|i| glyphs.get(i)).copied()
    }
    fn has_open_layer(&mut self) -> bool {
        self.engine.is_some() || (FLIPS && self.zc_ready)
    }
    fn open_layer_shadow_latched(&self) -> bool {
        FLIPS && self.zc_ready
    }
    fn open_layer_alpha(&self) -> bool {
        FLIPS && self.zc_ready
    }
    fn set_overlay_height(&mut self, h: u32) {
        self.zc_dma_want_h = h.clamp(trusted::BAND_H, scene::H);
    }
    fn overlay_height(&self) -> u32 {
        if FLIPS && self.zc_hw_active { self.zc_dma_hw_h } else { 0 }
    }
    fn open_layer(&mut self, rows: Option<Rect>, buf: usize) -> bool {
        if FLIPS && self.zc_ready {
            return match rows {
                Some(r) => {
                    if r.is_empty() || r.x0 != 0 || r.x1 != W || r.y1 != scene::H || r.y0 >= r.y1 {
                        return false;
                    }
                    let want = Some((r, buf & 1));
                    if !self.zc_hw_active || self.zc_target != want {
                        self.zc_target = want;
                        self.zc_dirty = true;
                    }
                    self.layer = Some(r);
                    true
                }
                None => {
                    self.retire_fb_flip(false);
                    if self.zc_hw_active || self.zc_target.is_some() {
                        self.zc_target = None;
                        self.zc_dirty = true;
                    }
                    self.layer = None;
                    true
                }
            };
        }
        let Some((e, n)) = self.engine else { return false };
        // DISP_OVL0 is writable only in a display_overlay build, once the M4U
        // confines it (supervisor.c); `probe` leaves `engine` None otherwise.
        if !cfg!(all(moto_board, display_overlay)) || !self.writable {
            return false;
        }
        for &(reg, value) in e.program(n, rows, OPEN_SURFACE_PA[buf & 1], ovl(planes::ovl::SRC_CON)).iter() {
            unsafe { ((OVL + reg) as *mut u32).write_volatile(value) };
        }
        #[cfg(target_arch = "aarch64")]
        unsafe {
            core::arch::asm!("dsb sy");
        }
        self.layer = rows;
        true
    }
    fn clean_open(&mut self, buf: usize, r: Rect) {
        // The Open Runtime writes its surfaces cached; the layer reads memory.
        // Display maps them read-only, which a clean by address needs (EL0, as
        // for scanout in `clean`). Whole rows: one contiguous range. On Fogona,
        // GPU-DMA-written surfaces are already in DRAM so cache clean is skipped.
        #[cfg(target_arch = "aarch64")]
        if ((cfg!(moto_board) && self.engine.is_some()) || (FLIPS && self.zc_ready)) && r.y0 < r.y1 {
            let idx = buf & 1;
            if cfg!(fogona_board) && self.gpu_dma[idx] {
                return;
            }
            let surface = OPEN_SURFACE[idx];
            let (mut a, end) = (surface + (r.y0 * W) as usize * 4, surface + (r.y1 * W) as usize * 4);
            unsafe {
                let ctr: u64;
                core::arch::asm!("mrs {0}, ctr_el0", out(reg) ctr);
                let line = 4usize << ((ctr >> 16) & 0xf);
                a &= !(line - 1);
                while a < end {
                    core::arch::asm!("dc cvac, {0}", in(reg) a);
                    a += line;
                }
                core::arch::asm!("dsb sy");
            }
        }
        let _ = (buf, r);
    }
    fn want_frame_done(&mut self, on: bool) {
        if cfg!(fogona_board) {
            if !self.writable || on == self.frame_wanted {
                return;
            }
            self.frame_wanted = on;
            if on {
                // Only clear INTF status while masked before unmasking INTR_EN.
                mdss_w32(FG_MDP_TOP + MDP_INTR_CLEAR, 0xffff_ffff);
                mdss_w32(FG_MDP_TOP + MDP_INTR_EN, MDP_INTR_INTF1_VSYNC);
            } else {
                mdss_w32(FG_MDP_TOP + MDP_INTR_EN, 0);
            }
            if on && self.frame_masked && self.frame_strays < 16 {
                self.frame_masked = unsafe { irq_ack(SLOT_FRAME_IRQ) } != 0;
            }
            return;
        }
        if !cfg!(all(moto_board, display_overlay)) || !self.writable || on == self.frame_wanted {
            return;
        }
        self.frame_wanted = on;
        let reg = |r: usize| (OVL + r) as *mut u32;
        unsafe {
            if on {
                reg(OVL_INTSTA).write_volatile(0);
                reg(OVL_INTEN).write_volatile(ovl(OVL_INTEN) | OVL_FRAME_DONE);
            } else {
                reg(OVL_INTEN).write_volatile(ovl(OVL_INTEN) & !OVL_FRAME_DONE);
            }
        }
        // Delivered before and held masked by the kernel: the next one may come.
        if on && self.frame_masked && self.frame_strays < 16 {
            self.frame_masked = unsafe { irq_ack(SLOT_FRAME_IRQ) } != 0;
        }
    }
    fn set_brightness(&mut self, percent: u8) {
        // (9 Dec, the owner: "we have a slider but you can't control the display brightness on
        // the phone yet") Settings' slider reaches here on every board (Settings › Display, sys
        // `brightness N`, SCREEN_BRIGHTNESS, the compositor's `set_brightness`; also 0 when the
        // screen goes off and the kept value when it comes on): what was asked is kept for the
        // status page, word 443, read over USB (`moto-package display-status`).
        let asks = (self.lit >> 16).wrapping_add(1) & 0xffff;
        self.lit = percent.min(100) as u32 | (cfg!(moto_board) as u32) << 8 | asks << 16;
        if cfg!(fogona_board) {
            // Moto G Play 2024 (9 Dec): every panel the stock dtbo lists for it (icnl9916c tm,
            // nt36528 csot, ili9883c txd) sets its backlight by DCS 0x51 (WRDISBV), two bytes,
            // levels 9..0x665 (`qcom,mdss-dsi-bl-pmic-control-type = "bl_ctrl_dcs"`,
            // `qcom,mdss-dsi-bl-max-level`). It goes out as Linux's msm DSI sends a command in
            // video mode (dsi_host.c, the 6G register map: dsi.xml + 4): the packet in memory the
            // MDSS reads 1:1 (the tail of scanout 0, past its pixels, which nothing shows), the
            // command engine on beside video for the one transfer, triggered by software and held
            // to the blanking, then the controller as it was.
            self.lit_dsi = fg_dcs_brightness(percent.min(100) as u32);
            return;
        }
        if !cfg!(moto_board) {
            return;
        }
        let p = (percent.min(100)) as u32;
        let lvl = (p * PANEL_MAX_BRIGHTNESS + 50) / 100;
        let hi = (lvl >> 8) & 0x07;
        let lo = lvl & 0xff;
        // MIPI DCS Long Write (0x39), 3 payload bytes [0x51, hi, lo], injected in VFP blanking.
        let data0 = 0x51 | (hi << 8) | (lo << 16);
        let con = (3 << 16) | (0x39 << 8) | (1 << 5) | (1 << 2) | (1 << 1) | 1;
        unsafe {
            ((DSI0 + DSI_VM_CMD_DATA0) as *mut u32).write_volatile(data0);
            ((DSI0 + DSI_VM_CMD_CON) as *mut u32).write_volatile(con);
            #[cfg(target_arch = "aarch64")]
            core::arch::asm!("dsb sy");
            let start = ((DSI0 + DSI_START) as *const u32).read_volatile();
            ((DSI0 + DSI_START) as *mut u32).write_volatile(start & !DSI_VM_CMD_START);
            #[cfg(target_arch = "aarch64")]
            core::arch::asm!("dsb sy");
            ((DSI0 + DSI_START) as *mut u32).write_volatile(start | DSI_VM_CMD_START);
            #[cfg(target_arch = "aarch64")]
            core::arch::asm!("dsb sy");
        }
    }
    fn scanout_double_buffered(&self) -> bool {
        FLIPS && self.scanout_db
    }
    fn scanout_ready(&self) -> bool {
        !self.scanout_double_buffered() || self.fb_pending.is_none()
    }
    fn wait_scanout_ready(&mut self) {
        if self.scanout_double_buffered() {
            self.retire_fb_flip(false);
        }
    }
    fn scanout_poll_hw(&mut self) -> bool {
        if !self.scanout_double_buffered() {
            return false;
        }
        let _ = self.retire_fb_flip(false);
        if matches!(self.zc_pending, Some((0 | 1, _, _))) {
            if let Some(open_buf) = self.retire_zc_flip(false) {
                self.zc_flips = self.zc_flips.wrapping_add(1);
                if self.fb_pending.is_none() && self.zc_pending.is_none() {
                    self.want_frame_done(false);
                }
                let _ = open_buf;
                return true;
            }
        }
        false
    }
    fn scanout_poll_late(&mut self) -> bool {
        if !self.scanout_double_buffered() {
            return false;
        }
        let _ = self.retire_fb_flip(false);
        let limit = FLIP_LATE_MS * self.ticks_per_ms().max(1);
        let now = self.ticks();
        let fb_late = self.fb_pending.is_some_and(|(_, since, _, _)| now.wrapping_sub(since) >= limit);
        let zc_late = self.zc_pending.is_some_and(|(_, since, _)| now.wrapping_sub(since) >= limit);
        if !fb_late && !zc_late {
            return false;
        }
        if fb_late {
            if let Some((buf, _, _, _)) = self.fb_pending.take() {
                self.fb_front = buf;
                self.fb_back = 1 - buf;
            }
        }
        let zc_open = if zc_late {
            self.zc_pending.take().map(|(b, _, _)| b)
        } else {
            None
        };
        if self.fb_pending.is_none() && self.zc_pending.is_none() {
            self.want_frame_done(false);
        }
        !matches!(zc_open, Some(0 | 1))
    }
    fn scanout_wrote(&mut self, r: Rect) {
        if !self.scanout_double_buffered() {
            return;
        }
        let r = r.intersect(&SCREEN);
        if r.is_empty() {
            return;
        }
        let (front, back) = (self.fb_front & 1, self.fb_back & 1);
        self.fb_stale[back].subtract(r);
        self.fb_stale[front].add(r);
        if self.zc_target.is_none() && r.y1 > trusted::BAND_H {
            self.alpha_clean_h[back] = 0;
        }
        self.fb_dirty = true;
    }
    fn scanout_pair_ready(&self) -> bool {
        self.scanout_ready() && self.zc_pending.is_none()
    }
    fn scanout_replaced_overlay(&mut self, height: u32) {
        self.alpha_clean_h[self.fb_back & 1] = height;
        self.scanout_wrote(Rect::new(0, 0, W, height));
    }
    fn scanout_sync_back(&mut self) {
        if !self.scanout_double_buffered() {
            return;
        }
        let _ = self.retire_fb_flip(false);
        if self.fb_pending.is_some() {
            return;
        }
        let want_h = if self.zc_target.is_some() {
            self.zc_dma_want_h.clamp(trusted::BAND_H, scene::H)
        } else {
            scene::H
        };
        self.sync_fb_back(want_h);
    }
    fn scanout_commit(&mut self) {
        if !self.scanout_double_buffered() {
            return;
        }
        let _ = self.retire_fb_flip(false);
        if !self.fb_dirty && !self.zc_dirty && self.zc_dma_want_h == self.zc_dma_hw_h {
            return;
        }
        let now = self.ticks();
        let (front, back) = (self.fb_front & 1, self.fb_back & 1);
        if let Some((_, open_buf)) = self.zc_target {
            let vig0_addr = FG_OPEN_SURFACE_PA[open_buf & 1];
            let dma_h = self.zc_dma_want_h.clamp(trusted::BAND_H, scene::H);
            if !self.zc_hw_active {
                if self.fb_pending.is_some() || self.zc_pending.is_some() {
                    return;
                }
                let mut fb_update = self.fb_dirty;
                let dma0_fb = if fb_update {
                    self.sync_fb_back(dma_h);
                    self.fb_dirty = false;
                    back
                } else if self.alpha_clean_h[front] < dma_h {
                    // Never stage stale opaque Lock/Prompt pixels onto DMA0 when activating dual-pipe.
                    self.zero_fb_rows(back, 0, dma_h);
                    self.fb_stale[back].subtract(Rect::new(0, 0, W, dma_h));
                    self.fb_stale[front].add(Rect::new(0, 0, W, dma_h));
                    self.alpha_clean_h[back] = dma_h;
                    fb_update = true;
                    back
                } else {
                    front
                };
                self.zc_dirty = false;
                let fc_arm = mdss_r32(FG_INTF_1 + INTF_FRAME_COUNT);
                fg_program_pipe(FG_VIG0, W, scene::H, 0, vig0_addr);
                fg_program_pipe(FG_DMA0, W, dma_h, 0, FG_SCANOUT_PA[dma0_fb]);
                fg_setup_lm(true);
                mdss_w32(FG_CTL_0 + CTL_LAYER_0, CTL_LAYER0_DUAL);
                fg_clear_layer_ext();
                mdss_w32(FG_CTL_0 + CTL_FETCH_PIPE_ACTIVE, CTL_FETCH_VIG0 | CTL_FETCH_DMA0);
                mdss_w32(
                    FG_CTL_0 + CTL_FLUSH,
                    CTL_FLUSH_VIG0 | CTL_FLUSH_DMA0 | CTL_FLUSH_LM0 | CTL_FLUSH_CTL,
                );
                self.zc_hw_active = true;
                self.zc_dma_hw_h = dma_h;
                self.zc_pending = Some((open_buf & 1, now, fc_arm));
                if fb_update {
                    self.fb_pending = Some((back, now, fc_arm, CTL_FLUSH_DMA0));
                }
                self.want_frame_done(true);
                return;
            }
            // Steady-state dual-pipe: `VIG0` (`OPEN_SURFACE`) and `DMA0` (`SCANOUT`) commit independently.
            let dma_resize = dma_h != self.zc_dma_hw_h;
            let do_zc = self.zc_dirty && self.zc_pending.is_none();
            let do_fb = (self.fb_dirty || dma_resize) && self.fb_pending.is_none();
            if !do_zc && !do_fb {
                return;
            }
            let mut flush = CTL_FLUSH_CTL;
            if do_zc {
                self.zc_dirty = false;
                mdss_w32(FG_VIG0 + SSPP_SRC0_ADDR, vig0_addr);
                flush |= CTL_FLUSH_VIG0;
            }
            let mut new_fb_pending = None;
            if do_fb {
                let target_dma_fb = if self.fb_dirty {
                    self.sync_fb_back(dma_h);
                    self.fb_dirty = false;
                    new_fb_pending = Some(back);
                    back
                } else {
                    new_fb_pending = Some(front);
                    front
                };
                if dma_resize {
                    fg_program_pipe(FG_DMA0, W, dma_h, 0, FG_SCANOUT_PA[target_dma_fb]);
                    self.zc_dma_hw_h = dma_h;
                    flush |= CTL_FLUSH_DMA0 | CTL_FLUSH_LM0;
                } else {
                    mdss_w32(FG_DMA0 + SSPP_SRC0_ADDR, FG_SCANOUT_PA[target_dma_fb]);
                    flush |= CTL_FLUSH_DMA0;
                }
            }
            let fc_arm = mdss_r32(FG_INTF_1 + INTF_FRAME_COUNT);
            mdss_w32(FG_CTL_0 + CTL_FLUSH, flush);
            if do_zc {
                self.zc_pending = Some((open_buf & 1, now, fc_arm));
            }
            if let Some(fb_b) = new_fb_pending {
                self.fb_pending = Some((fb_b, now, fc_arm, CTL_FLUSH_DMA0));
            }
            self.want_frame_done(true);
            return;
        }

        if self.fb_pending.is_some() || (self.zc_hw_active && self.zc_pending.is_some()) {
            return;
        }
        let fb_update = self.fb_dirty;
        let target_fb = if fb_update {
            self.sync_fb_back(scene::H);
            self.fb_dirty = false;
            back
        } else {
            front
        };
        if self.zc_hw_active {
            self.zc_dirty = false;
            let fc_arm = mdss_r32(FG_INTF_1 + INTF_FRAME_COUNT);
            fg_program_pipe(FG_VIG0, W, scene::H, 0, FG_SCANOUT_PA[target_fb]);
            fg_setup_lm(false);
            mdss_w32(FG_CTL_0 + CTL_LAYER_0, self.fg_boot_layer0);
            fg_clear_layer_ext();
            mdss_w32(FG_CTL_0 + CTL_FETCH_PIPE_ACTIVE, CTL_FETCH_VIG0);
            mdss_w32(
                FG_CTL_0 + CTL_FLUSH,
                CTL_FLUSH_VIG0 | CTL_FLUSH_DMA0 | CTL_FLUSH_LM0 | CTL_FLUSH_CTL,
            );
            self.zc_hw_active = false;
            self.zc_dma_hw_h = 0;
            if fb_update {
                self.fb_pending = Some((back, now, fc_arm, CTL_FLUSH_VIG0));
            } else {
                self.zc_pending = Some((0xff, now, fc_arm));
            }
        } else if fb_update {
            self.zc_dirty = false;
            let fc_arm = mdss_r32(FG_INTF_1 + INTF_FRAME_COUNT);
            mdss_w32(FG_VIG0 + SSPP_SRC0_ADDR, FG_SCANOUT_PA[back]);
            mdss_w32(FG_CTL_0 + CTL_FLUSH, CTL_FLUSH_VIG0 | CTL_FLUSH_CTL);
            self.fb_pending = Some((back, now, fc_arm, CTL_FLUSH_VIG0));
        } else {
            self.zc_dirty = false;
            return;
        }
        self.want_frame_done(true);
    }
}

impl Board {
    /// The end-of-frame interrupt arrived (or a stray one: OVL0 says no frame
    /// completed, as with the wrong polarity). Returns `(flipped, wake_open)` where
    /// `flipped` says `d.tick` already ran and `wake_open` says the Open Runtime may draw.
    fn frame_signal(&mut self, d: &mut server::Display) -> (bool, bool) {
        if FLIPS && self.scanout_db {
            self.frame_masked = true;
            self.frame_irqs = self.frame_irqs.wrapping_add(1);
            let status = mdss_r32(FG_MDP_TOP + MDP_INTR_STATUS);
            mdss_w32(FG_MDP_TOP + MDP_INTR_CLEAR, status | MDP_INTR_INTF1_VSYNC);
            let done = status & MDP_INTR_INTF1_VSYNC != 0;
            if !done {
                self.frame_strays = self.frame_strays.wrapping_add(1);
                fg_clear_stray_mdss_irqs();
            }
            let mut flipped = false;
            let mut open_reclaimed = false;
            if done {
                let fb_ret = self.retire_fb_flip(true);
                let zc_ret = self.retire_zc_flip(true);
                flipped = fb_ret || zc_ret.is_some();
                let mut comp_done = false;
                if let Some(open_buf) = zc_ret {
                    if open_buf != 0xff {
                        comp_done = d.comp.frame_done(self, false);
                        open_reclaimed = comp_done;
                    }
                    self.zc_flips = self.zc_flips.wrapping_add(1);
                }
                if flipped && !comp_done {
                    d.comp.flips = d.comp.flips.wrapping_add(1);
                }
            }
            if self.fb_pending.is_none() && self.zc_pending.is_none() {
                self.want_frame_done(false);
            }
            if flipped {
                d.tick(self);
            }
            if self.frame_wanted && self.frame_masked && self.frame_strays < 16 {
                self.frame_masked = unsafe { irq_ack(SLOT_FRAME_IRQ) } != 0;
            }
            return (flipped, open_reclaimed);
        }
        self.frame_masked = true;
        self.frame_irqs = self.frame_irqs.wrapping_add(1);
        let status = ovl(OVL_INTSTA);
        if cfg!(all(moto_board, display_overlay)) && self.writable {
            unsafe { ((OVL + OVL_INTSTA) as *mut u32).write_volatile(0) };
        }
        let done = status & OVL_FRAME_DONE != 0;
        if !done {
            self.frame_strays = self.frame_strays.wrapping_add(1);
        }
        let flipped = done && d.comp.frame_done(self, false);
        // Nothing waits for it (the check at start, `run`): no more.
        if d.comp.pending.is_none() {
            self.want_frame_done(false);
        }
        // Still waiting (a stray signal): the next end of frame. After many
        // strays the interrupt stays masked and late flips take over.
        if self.frame_wanted && self.frame_strays < 16 {
            self.frame_masked = unsafe { irq_ack(SLOT_FRAME_IRQ) } != 0;
        }
        (flipped, flipped)
    }

    /// The beam (Moto G Play 2024): the line since row 0 of the panel's
    /// frame began (rows 0..1600 are sent on lines 0..1600, then the
    /// blanking up to the second number, the lines a frame: about 2900 at
    /// 60 Hz, 1940 at 90 Hz) and the lines a frame. None until the counter
    /// checked out (intf_beam.rs: a burst at start, three later reads), if
    /// it was refused, while it stands still (the engine stopped), and on
    /// every other board. One read of a register (about 0.2 us); never the
    /// checks themselves (`beam_check`, between requests: a burst spins 4 ms,
    /// never in the middle of a print).
    fn beam_line(&mut self) -> Option<(u32, u32)> {
        #[cfg(fogona_beam)]
        if scan().on() {
            return scan().step(&mut intf, &mut clock_ns).0.map(|p| (p.line, p.vtotal));
        }
        None
    }

    /// Until the beam is believed or refused, each pass of the loop reads it
    /// once more (the checks need reads 120 ms to 1 s after the burst; a
    /// burst the clock disturbed is tried again here a second later).
    fn beam_check(&mut self) {
        #[cfg(fogona_beam)]
        if scan().probing() {
            let _ = scan().step(&mut intf, &mut clock_ns);
        }
    }
}

/// Convert a 32-bit `CNTVCT_EL0` low-word touch sample timestamp to 64-bit monotonic ns.
fn ring_ticks_ns(sample_ticks32: u32) -> u64 {
    let (now_ticks, freq) = counter();
    let age_ticks = (now_ticks as u32).wrapping_sub(sample_ticks32);
    let ticks64 = if age_ticks < 0x8000_0000 {
        now_ticks.saturating_sub(u64::from(age_ticks))
    } else {
        now_ticks
    };
    (ticks64 / freq) * 1_000_000_000 + (ticks64 % freq) * 1_000_000_000 / freq
}

impl server::Board for Board {
    fn now_ns(&mut self) -> u64 {
        clock_ns()
    }
    fn scan_line(&mut self) -> Option<(u32, u32)> {
        self.beam_line()
    }
    fn usb_access(&mut self, word: u32) {
        // At once, not with `publish`: the next pixels may be a passcode pad's, and the USB
        // worker, which reads this after the pixels it copied, must not see them before it.
        if cfg!(any(moto_board, fogona_board)) {
            use core::sync::atomic::{fence, Ordering::SeqCst};
            fence(SeqCst);
            unsafe { (STATUS as *mut u32).add(USB_WORD).write_volatile(word) };
            fence(SeqCst);
            #[cfg(target_arch = "aarch64")]
            unsafe {
                core::arch::asm!("dsb sy");
            }
        }
    }
    fn fp_state(&mut self) -> Option<server::FpState> {
        if !cfg!(fp_service) {
            return None;
        }
        let word = |idx: usize| unsafe { ((FP_STATE + idx * 4) as *const u32).read_volatile() };
        let magic = word(0);
        if magic != 0x3130_5046 {
            return None;
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
        Some(server::FpState {
            magic,
            enrolled_cnt: word(8),
            op_kind: word(15),
            op_status: word(16),
            last_id: word(19),
            event_seq: word(27),
        })
    }
    fn ring_live(&mut self) -> bool {
        self.shm.is_live() || ring(1) == RING_LIVE
    }
    fn touch_ring_authoritative(&mut self) -> bool {
        self.shm.is_live()
    }
    fn ring_next_meta_ns(&mut self) -> Option<(i32, i32, bool, u8, u64)> {
        let now = self.now_ns();
        if let Some(v) = self.shm.next_primary(now) {
            return Some(v);
        }
        if !self.ring_live() {
            return None;
        }
        let written = ring(2);
        // Cold boot starts at 0 so the very first tap is never dropped; a
        // restarted Display already snapshotted `written` in `probe()`.
        let mut read = *self.read.get_or_insert(0);
        if written.wrapping_sub(read) > RING_CAP {
            read = written.wrapping_sub(RING_CAP); // fell behind: the newest RING_CAP
        }
        if read == written {
            self.read = Some(read);
            return None;
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
        let at = 4 + 4 * (read % RING_CAP) as usize;
        self.read = Some(read.wrapping_add(1));
        let flags = ring(at + 2);
        let down = (flags & 1) != 0;
        let slot_meta = if (flags & 0x80) != 0 {
            (((flags >> 8) & 0x0f) as u8) | 0x80
        } else {
            0
        };
        let t_ns = ring_ticks_ns(ring(at + 3));
        Some((ring(at) as i32, ring(at + 1) as i32, down, slot_meta, t_ns))
    }
    fn ring_next_meta(&mut self) -> Option<(i32, i32, bool, u8)> {
        self.ring_next_meta_ns().map(|(x, y, d, m, _)| (x, y, d, m))
    }
    fn ring_next(&mut self) -> Option<(i32, i32, bool)> {
        self.ring_next_meta().map(|(x, y, d, _)| (x, y, d))
    }
    fn ring_mt_next(&mut self) -> Option<server::TouchSample> {
        let now = self.now_ns();
        if let Some(s) = self.shm.next_mt(now) {
            return Some(s);
        }
        if !self.ring_live() || ring(MT_HDR) != MT_MAGIC {
            return None;
        }
        let cap = ring(MT_HDR + 2).clamp(1, MT_CAP);
        let written = ring(MT_HDR + 1);
        let mut read = *self.mt_read.get_or_insert(0);
        if written.wrapping_sub(read) > cap {
            read = written.wrapping_sub(cap);
        }
        if read == written {
            self.mt_read = Some(read);
            return None;
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
        let at = MT_DATA + MT_WORDS * (read % cap) as usize;
        let mut words = [0u32; MT_WORDS];
        for (k, w) in words.iter_mut().enumerate() {
            *w = ring(at + k);
        }
        self.mt_read = Some(read.wrapping_add(1));
        decode_multi_words(&words)
    }
    fn sample(&mut self) -> Option<(i32, i32, bool)> {
        // Touch's SAMPLE (events.c): valid | down << 1, x, y.
        let r = Message::new(1, 0, 0).call(SLOT_TOUCH);
        (r.op & 1 != 0).then(|| (r.key as i32, r.value as i32, r.op & 2 != 0))
    }
    fn sample_multi(&mut self) -> Option<server::TouchSample> {
        if !cfg!(fogona_board) {
            let (x, y, down) = self.sample()?;
            let mut s = server::TouchSample {
                x,
                y,
                down,
                any_down: down,
                primary_id: 0,
                count: usize::from(down),
                slots: [server::TouchSlot::default(); TOUCH_SLOTS],
            };
            if down {
                s.slots[0] = server::TouchSlot { id: 0, x, y, ev: 2, p: 0, down: true };
            }
            return Some(s);
        }
        // Touch's SAMPLE_MULTI (events.c): 14-word seL4 reply with primary + up to 6 slots.
        let r = Message::new(2, 0, 0).call(SLOT_TOUCH);
        let words: [u32; MT_WORDS] = unsafe { core::mem::transmute(r) };
        decode_multi_words(&words)
    }
    fn key_window(&mut self) -> &mut [u8] {
        unsafe { core::slice::from_raw_parts_mut(KEY_WINDOW as *mut u8, 4096) }
    }
    fn key_send(&mut self, len: usize) -> u32 {
        Message::new(STORAGE_APPS + 1, 0, server::vfsproto::VFS).with_arg(len as u32).call(SLOT_STORAGE).op
    }
    fn owner_os(&mut self, m: Message) -> Message {
        m.call(SLOT_STORAGE)
    }
    fn kdf_iterations(&mut self) -> u32 {
        let t = self.now_ns();
        let _ = trusted::kdf::pbkdf2(b"calibrate", &[0x5a; 16], trusted::kdf::PROBE);
        trusted::kdf::iterations_for(self.now_ns() - t)
    }
}

pub fn run() -> ! {
    use server::Board as _;
    let mut d = server::Display::new();
    let mut board = Board {
        read: None,
        mt_read: None,
        engine: None,
        layer: None,
        reclaimed: 0,
        frame_wanted: false,
        frame_masked: true,
        frame_irqs: 0,
        frame_strays: 0,
        confined: [0; 9],
        writable: false,
        published_ns: 0,
        sequence: 0,
        gpu_state: 0,
        gpu_dma: [false; 2],
        open_ro_stale: [Damage::new(), Damage::new()],
        #[cfg(fogona_cached_scanout)]
        touched: scanout_cache::Touched::new(),
        scanout_db: false,
        fb_front: 0,
        fb_back: 1,
        fb_pending: None,
        fb_dirty: false,
        fb_stale: [Damage::new(), Damage::new()],
        alpha_clean_h: [0; 2],
        zc_ready: false,
        zc_hw_active: false,
        zc_target: None,
        zc_dirty: false,
        zc_pending: None,
        zc_dma_want_h: trusted::BAND_H,
        zc_dma_hw_h: 0,
        zc_flips: 0,
        gpu_blits: 0,
        fg_boot_layer0: (1 << 24) | (2 << 0),
        lit: 0,
        lit_dsi: 0,
        shm: shm_touch::ShmTouch::new(),
        #[cfg(frame_doorbell)]
        bell: false,
    };
    #[cfg(frame_doorbell)]
    board.bell_probe();
    board.probe();
    // Nothing over the cable until Display has said so itself.
    board.usb_access(0);
    let boot_now = board.now_ns();
    board.shm.publish(&d, boot_now);
    // The beam's registers and its burst (4 ms), once, before anything is
    // drawn; then checked on the loop's passes (`beam_check`).
    board.beam_check();
    // The end-of-frame interrupt once, to see it come (the status page's count).
    if board.engine.is_some() {
        board.want_frame_done(true);
    }
    let timer = unsafe { timekeeper_live() } != 0;
    // The deadline asked for last (a later one need not be asked for again:
    // an early pass costs nothing).
    let mut armed: Option<u64> = None;
    loop {
        if timer {
            let now = board.now_ns();
            let ms = d.next_tick_ms(now, board.ring_live());
            let ms = if board.scanout_pending() {
                Some(ms.map_or(FLIP_LATE_MS, |m| m.min(FLIP_LATE_MS)))
            } else {
                ms
            };
            if let Some(ms) = ms {
                let at = now + ms as u64 * 1_000_000;
                if armed.map_or(true, |a| at < a || a <= now) {
                    unsafe { timekeeper_arm_ms(ms) };
                    armed = Some(at);
                }
            }
        }
        let (badge, m) = Message::receive(SERVER);
        if badge & (TIMER_BADGE | TOUCH_SIGNAL | FRAME_SIGNAL) != 0 {
            // A signal, not a message: nobody waits for a reply. The end of
            // a frame first: a surface waiting for it goes on the layer, and
            // the Open Runtime is woken to draw into the other. Touch's,
            // while nothing covers the Open Runtime's rows, is passed on to
            // it (it asks for its touches); otherwise the reports are read here.
            let (flipped, wake_open_flip) = if badge & FRAME_SIGNAL != 0 {
                board.frame_signal(&mut d)
            } else {
                (false, false)
            };
            let flips_before = d.comp.flips;
            let wake_open = badge & TOUCH_SIGNAL != 0 && d.touch_arrived(&mut board);
            if badge & TIMER_BADGE != 0 && !flipped {
                d.tick(&mut board);
            }
            let late_flipped = !flipped && d.comp.flips != flips_before;
            if wake_open || wake_open_flip || late_flipped {
                unsafe { worker_signal(SLOT_OPEN_WAKE) };
            }
            let now = board.now_ns();
            board.publish(&d, now);
            board.shm.publish(&d, now);
            board.beam_check();
            continue;
        }
        d.call(&mut board, badge, m).reply();
        // After the answer: the caller does not wait for the status page.
        let now = board.now_ns();
        board.publish(&d, now);
        board.shm.publish(&d, now);
        board.beam_check();
    }
}
