//! The agent's eyes and hands on this phone, for Rose's phone tasks and
//! look_at_screen (companion/mac/voice/violet_voice/phone.py). The paired Mac sends
//! {"t":"phone","id":N,"action":...}; the answer is {"t":"phone_result","id":N,
//! "result":{...}} in the shapes Rose's vision controller reads: a screenshot
//! is {"status":"ok","imageBase64":PNG,"width","height","displayWidth",
//! "displayHeight","packageName","screenshotId"}; a gesture is
//! {"status":"gesture_dispatched"}. The Open Runtime does the seeing and
//! touching (`screenshot` and `gesture` in /dev/violet/sys, agent only).
use serde_json::{json, Value};
use std::time::Duration;

/// Maximum raw PNG bytes before base64 so the JSON record stays safely under
/// the Chariot relay's 1 MiB message limit (680 KiB * 4/3 ≈ 907 KiB).
const MAX_PNG_BYTES: usize = 680 * 1024;
/// How long to wait for the user to answer Display's trusted consent prompt.
const CONSENT_WAIT_POLLS: usize = 60;
const CONSENT_POLL_MS: u64 = 200;

/// The answer to one phone command.
pub fn run(action: &str, args: &Value, shot: &mut u64, pairing: Option<&str>, connected: impl Fn() -> bool) -> Value {
    match action {
        "screenshot_display" => screenshot_display(shot, pairing, connected),
        "screenshot" if args["mode"].as_str() == Some("display") => screenshot_display(shot, pairing, connected),
        "screenshot" => {
            let mode = args["mode"].as_str().unwrap_or("app");
            screenshot(shot, mode)
        }
        "screen_share_stop" => {
            let r = violet::sys("screen-share stop");
            if r.starts_with("ok") {
                json!({"status": "ok", "sharing": false})
            } else {
                json!({"status": "failed", "reason": r.trim_start_matches("error ").trim()})
            }
        }
        "screen_share_status" => {
            let r = violet::sys("screen-share status");
            let f: Vec<&str> = r.split_whitespace().collect();
            match f.as_slice() {
                ["active", app, mode, ..] => json!({"status": "ok", "sharing": true, "app": app, "mode": mode}),
                ["off", ..] => json!({"status": "ok", "sharing": false}),
                _ => json!({"status": "unavailable", "errorCode": r.trim()}),
            }
        }
        "gesture" => gesture(args),
        "open_app" => {
            let name = args["app"].as_str().unwrap_or("");
            if !crate::secure_name(name) && name != "agent" {
                return json!({"status": "rejected", "reason": "not an app name"});
            }
            let r = violet::sys(&format!("open /apps/{name}"));
            if !r.starts_with("ok") {
                return json!({"status": "failed", "reason": r.trim_start_matches("error ").trim()});
            }
            std::thread::sleep(Duration::from_millis(900));
            json!({"status": "opened", "observation": screenshot(shot, "app")})
        }
        "home" => {
            violet::sys("home");
            std::thread::sleep(Duration::from_millis(500));
            json!({"status": "action_accepted"})
        }
        "list_apps" => json!({"status": "ok", "apps": apps()}),
        // The app in front, without capturing pixels: Rose's life works in apps only while the phone sits on Home.
        "front" => {
            let r = violet::sys("front");
            let f: Vec<&str> = r.split_whitespace().collect();
            match f.as_slice() {
                ["ok", front, ..] => json!({"status": "ok", "packageName": front}),
                _ => json!({"status": "unavailable", "errorCode": r.trim()}),
            }
        }
        // Semantic UI Tree (`violet.ui_tree.v1`) parity across Physical Device & Emulator.
        "ui_tree" => {
            let r = violet::sys("ui-tree");
            let trimmed = r.trim();
            if trimmed.starts_with('{') {
                serde_json::from_str(trimmed)
                    .unwrap_or_else(|_| json!({"status": "unavailable", "errorCode": "invalid_ui_tree"}))
            } else {
                json!({"status": "unavailable", "errorCode": trimmed})
            }
        }
        // Inspect the active "From your Mac" staged offer (if any).
        "offer_status" => {
            if let Ok(raw) = std::fs::read_to_string("/tmp/.agent-offer.json") {
                if let Ok(offer) = serde_json::from_str::<Value>(&raw) {
                    return json!({"status": "ok", "offer": offer});
                }
            }
            json!({"status": "ok", "offer": Value::Null})
        }
        _ => json!({"status": "unsupported", "reason": format!("{action} is not available on VioletOS")}),
    }
}

/// Bridge structured owner requests without letting a remote string become a
/// different Runtime command. Payloads are opaque hex (or "-" for empty).
pub fn app_api(args: &Value, connected: impl Fn() -> bool) -> Value {
    if !connected() {
        return json!({"status": "offline"});
    }
    let invalid = || json!({"status": "failed", "errorCode": "invalid_request"});
    let id = || args["id"].as_u64();
    let verb = args["verb"].as_str();
    let line = match verb {
        Some("discover") => "app-api discover".to_string(),
        Some("call") => {
            let (Some(pid), Some(method), Some(payload)) = (
                args["pid"].as_u64().and_then(|n| u32::try_from(n).ok()),
                args["method"].as_str(), args["payload"].as_str(),
            ) else { return invalid() };
            if method.is_empty() || method.len() > 32
                || !method.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                || !(payload == "-" || (!payload.is_empty() && payload.len() <= 2048
                    && payload.len() % 2 == 0 && payload.bytes().all(|b| b.is_ascii_hexdigit()))) {
                return invalid();
            }
            format!("app-api call {pid} {method} {payload}")
        }
        Some("result") => match id() { Some(id) => format!("app-api result {id}"), _ => return invalid() },
        Some("cancel") => match id() { Some(id) => format!("app-api cancel {id}"), _ => return invalid() },
        _ => return invalid(),
    };
    let answer = violet::sys(&line);
    let (status, rest) = answer.split_once(' ').unwrap_or((&answer, ""));
    match status {
        "ok" if verb == Some("discover") => {
            let mut fields = rest.split_whitespace();
            let (Some(pid), Some(app)) = (fields.next().and_then(|s| s.parse::<u32>().ok()), fields.next()) else {
                return json!({"status": "failed", "errorCode": "invalid_response"});
            };
            json!({"status": "ok", "pid": pid, "app": app, "methods": fields.collect::<Vec<_>>()})
        }
        "ok" if verb == Some("call") => match rest.parse::<u64>() {
            Ok(id) => json!({"status": "ok", "id": id}),
            Err(_) => json!({"status": "failed", "errorCode": "invalid_response"}),
        },
        "ok" if verb == Some("result") => json!({"status": "ok", "payload": rest}),
        "ok" => json!({"status": "ok"}),
        "pending" => json!({"status": "pending"}),
        _ => json!({"status": "failed", "errorCode": rest}),
    }
}

/// Map a `/dev/violet/sys` screenshot refusal to a structured protocol response.
fn screenshot_error(raw: &str) -> Value {
    let code = raw.trim().strip_prefix("error ").unwrap_or(raw.trim());
    match code {
        "credential_active" => json!({"status": "restricted", "errorCode": code, "reason": "Finish or cancel credential entry or Bluetooth pairing before sharing."}),
        "display_busy" => json!({"status": "unavailable", "errorCode": code, "reason": "The display is off or changing. Try again with the screen awake and steady."}),
        "denied" => json!({"status": "denied", "errorCode": "consent_denied", "reason": "Screen sharing was declined on the phone."}),
        "consent_required" | "pending" => json!({"status": "consent_required", "errorCode": "consent_timeout", "reason": "Approve the screen-sharing prompt on your phone and try again."}),
        "sensitive_ui" => json!({"status": "restricted", "errorCode": "sensitive_ui", "reason": "Sensitive system screens cannot be shared."}),
        "wrong_app" => json!({"status": "restricted", "errorCode": "wrong_app", "reason": "Screen sharing is limited to the authorized app. Switch back to that app or stop sharing first."}),
        "revoked" => json!({"status": "revoked", "errorCode": "revoked", "reason": "Screen sharing was revoked."}),
        "locked" => json!({"status": "locked", "errorCode": "locked", "reason": "Unlock the phone before sharing."}),
        "busy" => json!({"status": "unavailable", "errorCode": "overlay_active", "reason": "A system overlay is covering the display. Finish or dismiss it before sharing."}),
        "the open apps are not on screen" => json!({"status": "unavailable", "errorCode": "app_not_visible", "reason": "The app is not on screen. Bring it to the front before sharing."}),
        _ => json!({"status": "unavailable", "errorCode": code, "reason": code}),
    }
}

/// Downsample an RGB image by 2x in each dimension.
fn downsample2(w: u32, h: u32, rgb: &[u8]) -> (u32, u32, Vec<u8>) {
    let (nw, nh) = ((w / 2).max(1), (h / 2).max(1));
    let mut out = Vec::with_capacity((nw * nh * 3) as usize);
    for y in 0..nh {
        let sy = (y * 2) as usize;
        for x in 0..nw {
            let sx = (x * 2) as usize;
            let at = (sy * w as usize + sx) * 3;
            out.extend_from_slice(&rgb[at..at + 3]);
        }
    }
    (nw, nh, out)
}

/// Encode an RGB frame as PNG, stepping down once if needed to fit the relay message cap.
fn encode_png_bounded(w: u32, h: u32, rgb: &[u8]) -> (u32, u32, Vec<u8>) {
    let data = png(w, h, rgb);
    if data.len() <= MAX_PNG_BYTES || w < 2 || h < 2 {
        return (w, h, data);
    }
    let (nw, nh, small) = downsample2(w, h, rgb);
    (nw, nh, png(nw, nh, &small))
}

/// What the explicitly authorized foreground app shows, as a PNG at half size.
fn screenshot(shot: &mut u64, mode: &str) -> Value {
    let cmd = if mode == "once" { "screenshot once" } else { "screenshot" };
    let mut r = violet::sys(cmd);
    let mut polls = 0;
    while matches!(r.trim(), "error consent_required" | "error pending") && polls < CONSENT_WAIT_POLLS {
        std::thread::sleep(Duration::from_millis(CONSENT_POLL_MS));
        r = violet::sys(cmd);
        polls += 1;
    }
    read_screenshot(shot, &r, "/tmp/.agent-screen")
}

fn screenshot_display(shot: &mut u64, pairing: Option<&str>, connected: impl Fn() -> bool) -> Value {
    const PATH: &str = "/tmp/.agent-display";
    static CAPTURE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let Ok(_capture) = CAPTURE.try_lock() else { return screenshot_error("error display_busy") };
    let _ = std::fs::remove_file(PATH);
    let Some(pairing) = pairing else { return screenshot_error("error revoked") };
    let begin_command = format!("screenshot display paired {pairing}");
    let mut begin = String::new();
    for _ in 0..10 {
        if !connected() {
            return screenshot_error("error revoked");
        }
        begin = violet::sys(&begin_command);
        if begin.trim() != "error display_busy" {
            break;
        }
        std::thread::sleep(Duration::from_millis(37));
    }
    let Some(id) = begin.trim().strip_prefix("pending ").and_then(|s| s.parse::<u32>().ok()) else {
        return screenshot_error(&begin);
    };
    let cmd = format!("screenshot display {id}");
    for _ in 0..CONSENT_WAIT_POLLS {
        std::thread::sleep(Duration::from_millis(CONSENT_POLL_MS));
        if !connected() {
            break;
        }
        let r = violet::sys(&cmd);
        if r.starts_with("pending ") {
            continue;
        }
        if connected() {
            let mut result = read_screenshot(shot, &r, PATH);
            if result["status"] == "ok" {
                result["releaseTicket"] = json!(id);
            }
            return result;
        }
        break;
    }
    violet::sys(&format!("{cmd} cancel"));
    let _ = std::fs::remove_file(PATH);
    screenshot_error(if connected() { "error pending" } else { "error revoked" })
}

/// Recheck the grant at the point the main loop hands the result to the paired link.
pub fn release_display(result: &mut Value) {
    if let Some(id) = result.as_object_mut().and_then(|fields| fields.remove("releaseTicket")).and_then(|v| v.as_u64()) {
        if violet::sys(&format!("screen-access release {id}")) != "ok" {
            *result = screenshot_error("error revoked");
        }
    }
}

fn read_screenshot(shot: &mut u64, r: &str, path: &str) -> Value {
    let f: Vec<&str> = r.split_whitespace().collect();
    if f.first() != Some(&"ok") || f.len() < 6 {
        let _ = std::fs::remove_file(path);
        return screenshot_error(r);
    }
    let num = |i: usize| f[i].parse::<u32>().unwrap_or(0);
    let (w, h, dw, dh) = (num(1), num(2), num(3), num(4));
    let rgb = std::fs::read(path);
    let _ = std::fs::remove_file(path);
    let Ok(rgb) = rgb else {
        return json!({"status": "unavailable", "errorCode": "no screen image"});
    };
    if rgb.len() != (w * h * 3) as usize {
        return json!({"status": "unavailable", "errorCode": "short screen image"});
    }
    let (ew, eh, encoded) = encode_png_bounded(w, h, &rgb);
    *shot += 1;
    json!({"status": "ok", "imageBase64": base64(&encoded), "width": ew, "height": eh,
           "displayWidth": dw, "displayHeight": dh, "packageName": f[5], "screenshotId": format!("violet-{shot}"),
           "scope": if path == "/tmp/.agent-display" { "phone_display" } else { "app" }, "mimeType": "image/png"})
}

/// A tap ([x, y]) or a swipe ([x1, y1, x2, y2]) in display pixels.
fn gesture(args: &Value) -> Value {
    let p: Vec<i64> = args["points"].as_array().map(|a| a.iter().filter_map(|v| v.as_i64()).collect()).unwrap_or_default();
    let (cmd, wait) = match p.as_slice() {
        [x, y] => (format!("gesture {x} {y} {x} {y} 80"), 250),
        [x1, y1, x2, y2] => (format!("gesture {x1} {y1} {x2} {y2} 350"), 550),
        _ => return json!({"status": "rejected", "reason": "points must be [x, y] or [x1, y1, x2, y2]"}),
    };
    let r = violet::sys(&cmd);
    if !r.starts_with("ok") {
        return json!({"status": "failed", "reason": r.trim_start_matches("error ").trim()});
    }
    std::thread::sleep(Duration::from_millis(wait));
    json!({"status": "gesture_dispatched"})
}

/// The apps on Home: the built-in titled apps and the installed ones ("name<TAB>title" in /apps/.home).
fn apps() -> Vec<Value> {
    let titles = std::fs::read_to_string("/apps/.home").unwrap_or_default();
    titles
        .lines()
        .filter_map(|l| l.split_once('\t'))
        .filter(|(name, _)| *name != "agent")
        .map(|(name, title)| json!({"package": name, "label": title}))
        .collect()
}

/// An 8-bit RGB PNG: each row unfiltered, the whole zlib-compressed.
pub fn png(w: u32, h: u32, rgb: &[u8]) -> Vec<u8> {
    let mut raw = Vec::with_capacity((w as usize * 3 + 1) * h as usize);
    for row in rgb.chunks_exact(w as usize * 3) {
        raw.push(0);
        raw.extend_from_slice(row);
    }
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"IDAT", &miniz_oxide::deflate::compress_to_vec_zlib(&raw, 4));
    chunk(&mut out, b"IEND", &[]);
    out
}

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let crc = crc32(&out[start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

/// Standard base64 with padding (what Rose's decoder validates).
pub fn base64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            s.push(if i <= c.len() { A[(n >> (18 - 6 * i)) as usize & 63] as char } else { '=' });
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::app_api;
    use serde_json::json;

    #[test]
    fn app_api_rejects_disconnected_and_malformed_owner_requests() {
        assert_eq!(app_api(&json!({"verb": "discover"}), || false)["status"], "offline");
        for args in [
            json!({"verb": "call", "pid": 1, "method": "read\nlock", "payload": "-"}),
            json!({"verb": "call", "pid": 1, "method": "read", "payload": "00 11"}),
            json!({"verb": "call", "pid": 1, "method": "read", "payload": "f"}),
            json!({"verb": "result", "id": "1"}),
        ] {
            assert_eq!(app_api(&args, || true)["errorCode"], "invalid_request");
        }
    }

    #[test]
    fn base64_matches_the_standard() {
        assert_eq!(super::base64(b"Rose"), "Um9zZQ==");
        assert_eq!(super::base64(b"Violet"), "VmlvbGV0");
    }
    #[test]
    fn png_has_its_chunks() {
        let p = super::png(2, 1, &[255, 0, 0, 0, 0, 255]);
        assert!(p.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert_eq!(&p[12..16], b"IHDR");
        assert!(p.ends_with(&[0xae, 0x42, 0x60, 0x82])); // IEND's CRC
    }
    #[test]
    fn screenshot_error_maps_consent_and_isolation_codes() {
        assert_eq!(super::screenshot_error("error denied")["errorCode"], "consent_denied");
        assert_eq!(super::screenshot_error("error consent_required")["status"], "consent_required");
        assert_eq!(super::screenshot_error("error sensitive_ui")["errorCode"], "sensitive_ui");
        assert_eq!(super::screenshot_error("error wrong_app")["errorCode"], "wrong_app");
        assert_eq!(super::screenshot_error("error revoked")["errorCode"], "revoked");
        assert_eq!(super::screenshot_error("error locked")["status"], "locked");
        assert_eq!(super::screenshot_error("error busy")["status"], "unavailable");
        assert_eq!(super::screenshot_error("error busy")["errorCode"], "overlay_active");
        assert_eq!(super::screenshot_error("error the open apps are not on screen")["errorCode"], "app_not_visible");
    }
    #[test]
    fn downsample2_halves_dimensions() {
        let rgb = vec![10u8; 4 * 6 * 3];
        let (w, h, out) = super::downsample2(4, 6, &rgb);
        assert_eq!((w, h, out.len()), (2, 3, 2 * 3 * 3));
    }
}
