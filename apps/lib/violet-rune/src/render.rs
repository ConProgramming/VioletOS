use crate::{H, W};
use rune_core::color::Color;
use rune_cpu_boot::{Scene, Target, fill_masks, paint};
use rune_runtime::{Runtime, runtime::RuntimeCore};
use std::io::{self, ErrorKind};

const PIXELS: usize = W as usize * H as usize;
const BYTES: usize = PIXELS * 4;

/// Borrowed, resolved Rune frame, including its glyph masks and image atlas.
/// A backend must fill the entire tightly packed BGRA8888 target before
/// returning success and may neither retain these borrows nor present itself.
pub struct Frame<'a> {
    pub core: &'a RuntimeCore,
    pub clear: [f32; 4],
}

/// A synchronous frame rasterizer. A device or remote GPU implementation can
/// plug into this boundary; the caller owns transport, consent and timeouts.
/// The adapter's production default remains the local CPU rasterizer.
pub trait Backend {
    fn render(&mut self, frame: &Frame<'_>, target: &mut [u8]) -> io::Result<()>;
}

/// Rune's real software renderer, operating on a Violet BGRA surface.
#[derive(Default)]
pub struct CpuBackend;

impl Backend for CpuBackend {
    fn render(&mut self, frame: &Frame<'_>, target: &mut [u8]) -> io::Result<()> {
        if target.len() != BYTES {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "unexpected BGRA target size",
            ));
        }
        let core = frame.core;
        // Do not silently drop side tables the CPU scene cannot express. A
        // backend that supports them can consume the original resolved core.
        if !core.element_shaders().is_empty()
            || !core.layer_masks().is_empty()
            || !core.layer_motion_blurs().is_empty()
            || !core.layer_scroll_fade_blurs().is_empty()
            || !core.layer_drop_shadows().is_empty()
            || !core.presence_blur_cohort().is_empty()
        {
            return Err(io::Error::new(
                ErrorKind::Unsupported,
                "Rune frame requires additional GPU effects",
            ));
        }
        let scene = Scene::new(
            &core.instances,
            &core.text.atlas,
            &core.images,
            (W, H),
            frame.clear,
        )
        .fade_stops(core.fade_stops())
        .backdrop_filters(core.backdrop_filters())
        .effect_backdrops(core.effect_backdrops());
        paint(&scene, &mut Target::new(target, W, H), 1)
            .map(|_| ())
            .map_err(|reason| {
                io::Error::new(
                    ErrorKind::Unsupported,
                    format!("Rune CPU rejected frame: {reason:?}"),
                )
            })
    }
}

/// Use CPU for a frame an accelerator cannot represent. Other accelerator
/// errors switch to CPU until the caller explicitly retries the primary.
pub struct FallbackBackend<B> {
    primary: B,
    using_cpu: bool,
}

impl<B> FallbackBackend<B> {
    pub fn new(primary: B) -> Self {
        Self {
            primary,
            using_cpu: false,
        }
    }

    /// Whether an accelerator failure has disabled the primary until retry.
    pub fn using_cpu(&self) -> bool {
        self.using_cpu
    }

    pub fn retry_primary(&mut self) {
        self.using_cpu = false;
    }
}

impl<B: Backend> Backend for FallbackBackend<B> {
    fn render(&mut self, frame: &Frame<'_>, target: &mut [u8]) -> io::Result<()> {
        if !self.using_cpu {
            match self.primary.render(frame, target) {
                Ok(()) => return Ok(()),
                Err(error) if error.kind() == ErrorKind::Unsupported => {}
                Err(_) => self.using_cpu = true,
            }
        }
        // A failed accelerator may have written partial bytes. CPU recomputes
        // the frame from its clear colour and resolved scene.
        CpuBackend.render(frame, target)
    }
}

/// Render an ordinary tightly packed 720×1600 BGRA8888 frame. The elapsed
/// time is in seconds; the caller controls how its application clock advances.
pub fn render_with<S: 'static>(
    rt: &mut Runtime<S>,
    target: &mut [u8],
    dt: f64,
    clear: Color,
    backend: &mut impl Backend,
) -> io::Result<()> {
    if target.len() != BYTES || !dt.is_finite() || dt < 0.0 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "expected a 720x1600 BGRA surface and finite frame time",
        ));
    }
    rt.frame(dt);
    let core = rt.core_mut();
    fill_masks(&mut core.text.atlas, 1);
    backend.render(
        &Frame {
            core,
            clear: clear.premul_srgb(1.0),
        },
        target,
    )
}

pub fn render_cpu<S: 'static>(
    rt: &mut Runtime<S>,
    target: &mut [u8],
    dt: f64,
    clear: Color,
) -> io::Result<()> {
    render_with(rt, target, dt, clear, &mut CpuBackend)
}

/// Render into an existing Violet canvas's 0xAARRGGBB pixels without an
/// intermediate image allocation or a second framebuffer copy.
pub fn render_pixels<S: 'static>(
    rt: &mut Runtime<S>,
    pixels: &mut [u32],
    dt: f64,
    clear: Color,
) -> io::Result<()> {
    render_pixels_with(rt, pixels, dt, clear, &mut CpuBackend)
}

/// Render an existing Violet pixel canvas through the caller's selected
/// backend, including the same CPU fallback used by the standalone runner.
pub fn render_pixels_with<S: 'static>(
    rt: &mut Runtime<S>,
    pixels: &mut [u32],
    dt: f64,
    clear: Color,
    backend: &mut impl Backend,
) -> io::Result<()> {
    render_with(rt, bytes(pixels)?, dt, clear, backend)
}

pub(crate) fn render_canvas<S: 'static>(
    rt: &mut Runtime<S>,
    canvas: &mut violet::Canvas,
    dt: f64,
    clear: Color,
    backend: &mut impl Backend,
) -> io::Result<()> {
    if canvas.w != W as usize || canvas.h != H as usize {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "unexpected Violet canvas geometry",
        ));
    }
    render_pixels_with(rt, &mut canvas.px, dt, clear, backend)
}

fn bytes(pixels: &mut [u32]) -> io::Result<&mut [u8]> {
    if pixels.len() != PIXELS || !cfg!(target_endian = "little") {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "expected 720x1600 little-endian pixels",
        ));
    }
    // A u32 slice is contiguous and aligned for u8. All bit patterns of both
    // types are valid; the exclusive borrow lasts through the renderer call.
    Ok(unsafe { std::slice::from_raw_parts_mut(pixels.as_mut_ptr().cast::<u8>(), BYTES) })
}
