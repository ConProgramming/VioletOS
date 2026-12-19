"""violet: the VioletOS phone for Python apps (screen, touch, text, sound, saved state).

A Python app is one file starting with `#!/bin/python3`, installed into /apps
like any program. The phone runs it with CPython 3.12 (an installed package:
/bin/python3 and /lib, which also holds this module and its font atlas).

    import violet
    from violet import BACKGROUND, PANEL, INK, MUTED, ACCENT

    s = violet.Screen()
    s.fill(BACKGROUND)
    s.header("Counter")                      # "< Home" and the title, as in every app
    s.button(60, 400, 600, 160, "Tap me")
    s.show()
    for e in violet.events():
        if e.down and e.inside(60, 400, 600, 160):
            ...

Text comes from the same Go fonts as the Rust apps, baked at sizes 24, 32, 40,
48, 64, 88 and 120 px (the nearest is used). Text is blended against `bg`
(default: the color of the last full-screen fill), so pass bg= when drawing on
a panel or button of another color.

On a Mac (no /dev/violet), or with VIOLET_FAKE=1, the screen is an in-memory
buffer and events() plays VIOLET_FAKE_EVENTS ("x,y;x,y;..." taps, or explicit
"down,x,y;move,x,y;up,x,y" gestures and "blur"/"focus") then ends
the app, so `./build NAME` can run it once before installing.
"""
import json
import mmap
import os
import struct
import sys
import threading
import time

W, H = 720, 1600


def rgb(r, g, b):
    return 0xFF000000 | (r << 16) | (g << 8) | b


BACKGROUND = rgb(0x14, 0x0E, 0x1E)
PANEL = rgb(0x2A, 0x20, 0x3C)
INK = rgb(0xEE, 0xEA, 0xF8)
MUTED = rgb(0xA8, 0x9C, 0xC4)
ACCENT = rgb(0xE6, 0x8C, 0xC8)
GREEN = rgb(0x45, 0xC4, 0x8F)
RED = rgb(0xF0, 0x60, 0x60)
BLACK = rgb(0, 0, 0)
WHITE = rgb(0xFF, 0xFF, 0xFF)

#: Where every app's "< Home" button is: x, y, width, height (below the
#: 72 px band; apps/lib/violet/src/lib.rs HOME_BOX).
HOME_BOX = (28, 84, 160, 58)

FAKE = (os.environ.get("VIOLET_FAKE") == "1" or not os.path.exists("/dev/violet/screen")) and not os.environ.get("VIOLET_HOST_SESSION")
_HOST_SESSION = os.environ.get("VIOLET_HOST_SESSION") or ""
_EVENT = struct.Struct("<QHHiii")
_PRESENT = struct.Struct("<6I")
_HOST_PRESENT = struct.Struct("<4I")
_present_sock = None
_sys_sock = None


def _px(color):
    return struct.pack("<I", color & 0xFFFFFFFF)


# ---- Fonts ----

class _Face:
    __slots__ = ("size", "bold", "ascent", "descent", "glyphs", "cache")

    def __init__(self, size, bold, ascent, descent):
        self.size, self.bold, self.ascent, self.descent = size, bold, ascent, descent
        self.glyphs = {}
        self.cache = {}


_faces = None
_atlas = b""


def _load_faces():
    global _faces, _atlas
    if _faces is not None:
        return _faces
    _faces = []
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "violet_font.bin")
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return _faces
    if data[:4] != b"VFNT":
        return _faces
    (count,) = struct.unpack_from("<H", data, 4)
    at = 6
    entries = []
    for _ in range(count):
        weight, _, size, ascent, descent, n = struct.unpack_from("<BBHhhH", data, at)
        at += 10
        face = _Face(size, weight == 1, ascent, descent)
        for _ in range(n):
            cp, adv, xmin, ymin, w, h, off = struct.unpack_from("<IfhhHHI", data, at)
            at += 20
            face.glyphs[chr(cp)] = (adv, xmin, ymin, w, h, off)
        entries.append(face)
    _atlas = memoryview(data)[at:]
    _faces = entries
    return _faces


def _face(size, bold):
    faces = [f for f in _load_faces() if f.bold == bold]
    if not faces:
        return None
    return min(faces, key=lambda f: abs(f.size - size))


def _blend_table(fg, bg):
    fr, fgg, fb = (fg >> 16) & 255, (fg >> 8) & 255, fg & 255
    br, bgg, bb = (bg >> 16) & 255, (bg >> 8) & 255, bg & 255
    return [bytes((bb + (fb - bb) * a // 255, bgg + (fgg - bgg) * a // 255, br + (fr - br) * a // 255, 255))
            for a in range(256)]


def text_width(s, size=40, bold=False):
    """The width in pixels of s at this size."""
    f = _face(size, bold)
    if f is None:
        return int(len(s) * size * 0.55)
    unknown = f.glyphs.get("?")
    return int(round(sum((f.glyphs.get(c) or unknown)[0] for c in s)))


# ---- The screen ----

class Screen:
    """The 720 x 1600 screen. Draw, then show() what changed."""

    def __init__(self):
        self.w, self.h = W, H
        self.bg = BACKGROUND
        self._header = False
        if FAKE:
            self._fd = None
            self.fb = bytearray(W * H * 4)
        elif _HOST_SESSION:
            import socket
            self._fd = os.open(os.path.join(_HOST_SESSION, "screen.bgra"), os.O_RDWR)
            self.fb = mmap.mmap(self._fd, W * H * 4)
            global _present_sock
            _present_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            _present_sock.connect(os.path.join(_HOST_SESSION, "present.sock"))
        else:
            self._fd = os.open("/dev/violet/screen", os.O_RDWR)
            self.fb = mmap.mmap(self._fd, W * H * 4)
        global _screen
        _screen = self

    # Shapes
    def fill(self, color):
        """Paint the whole screen; text drawn later blends against this color."""
        self.bg = color
        self.fb[:] = _px(color) * (W * H)

    def rect(self, x, y, w, h, color, radius=0):
        """A rectangle, with rounded corners when radius > 0."""
        x, y, w, h = int(x), int(y), int(w), int(h)
        px = _px(color)
        radius = max(0, min(int(radius), w // 2, h // 2))
        fb = self.fb
        for yy in range(max(0, y), min(H, y + h)):
            inset = 0
            if radius:
                dy = min(yy - y, y + h - 1 - yy)
                if dy < radius:
                    d = radius - dy - 0.5
                    inset = int(round(radius - (radius * radius - d * d) ** 0.5))
            x0, x1 = max(0, x + inset), min(W, x + w - inset)
            if x1 > x0:
                at = (yy * W + x0) * 4
                fb[at:at + (x1 - x0) * 4] = px * (x1 - x0)

    def circle(self, cx, cy, r, color):
        """A filled circle."""
        px = _px(color)
        fb = self.fb
        cx, cy, r = float(cx), float(cy), float(r)
        for yy in range(max(0, int(cy - r)), min(H, int(cy + r) + 1)):
            dy = yy + 0.5 - cy
            if abs(dy) > r:
                continue
            half = (r * r - dy * dy) ** 0.5
            x0, x1 = max(0, int(round(cx - half))), min(W, int(round(cx + half)))
            if x1 > x0:
                at = (yy * W + x0) * 4
                fb[at:at + (x1 - x0) * 4] = px * (x1 - x0)

    def line(self, x0, y0, x1, y1, color, width=4):
        """A straight line `width` pixels wide."""
        steps = int(max(abs(x1 - x0), abs(y1 - y0), 1))
        half = width / 2
        for i in range(0, steps + 1, max(1, int(half))):
            t = i / steps
            x, y = x0 + (x1 - x0) * t, y0 + (y1 - y0) * t
            self.rect(x - half, y - half, width, width, color)

    def pixels(self, x, y, w, h, data):
        """Copy raw pixels (w*h*4 bytes, 0xAARRGGBB little-endian) to x, y."""
        for row in range(h):
            yy = y + row
            if 0 <= yy < H:
                at = (yy * W + x) * 4
                self.fb[at:at + w * 4] = data[row * w * 4:(row + 1) * w * 4]

    # Text
    def text(self, x, y, s, size=40, color=INK, bold=False, bg=None):
        """Draw s with its top-left at x, y. Returns the width drawn."""
        f = _face(size, bold)
        if f is None:
            return text_width(s, size, bold)
        bg = self.bg if bg is None else bg
        key = (color, bg)
        rows_for = f.cache.get(key)
        if rows_for is None:
            rows_for = f.cache[key] = {}
        table = None
        unknown = f.glyphs.get("?")
        pen = float(x)
        base = int(y) + f.ascent
        fb = self.fb
        for ch in str(s):
            g = f.glyphs.get(ch) or unknown
            if g is None:
                continue
            adv, xmin, ymin, w, h, off = g
            if w and h:
                rows = rows_for.get(ch)
                if rows is None:
                    if table is None:
                        table = _blend_table(color, bg)
                    cov = _atlas[off:off + w * h]
                    rows = [b"".join([table[a] for a in cov[r * w:(r + 1) * w]]) for r in range(h)]
                    rows_for[ch] = rows
                gx = int(round(pen + xmin))
                gy = base - ymin - h
                c0, c1 = max(0, -gx), min(w, W - gx)
                if c1 > c0:
                    for r in range(h):
                        yy = gy + r
                        if 0 <= yy < H:
                            at = (yy * W + gx + c0) * 4
                            fb[at:at + (c1 - c0) * 4] = rows[r][c0 * 4:c1 * 4]
            pen += adv
        return int(round(pen - x))

    def text_center(self, x, y, w, s, size=40, color=INK, bold=False, bg=None):
        """Draw s centred in the span x .. x + w, top at y."""
        return self.text(x + (w - text_width(s, size, bold)) // 2, y, s, size, color, bold, bg)

    def line_height(self, size=40, bold=False):
        f = _face(size, bold)
        return (f.ascent - f.descent) if f else int(size * 1.2)

    # Widgets
    def button(self, x, y, w, h, label, bg=PANEL, ink=INK, size=40, bold=True):
        """A rounded button with a centred label."""
        self.rect(x, y, w, h, bg, radius=min(22, h // 2))
        lh = self.line_height(size, bold)
        self.text_center(x, y + (h - lh) // 2, w, label, size, ink, bold, bg)

    def header(self, title):
        """The "< Home" button and the title, as every VioletOS app draws them.
        Taps on the Home button then go home by themselves."""
        x, y, w, h = HOME_BOX
        self.button(x, y, w, h, "‹ Home", PANEL, INK, size=24, bold=False)
        self.text(40, 214 - (_face(48, True).ascent if _face(48, True) else 40), title, 48, INK, True)
        self._header = True

    # Showing
    def show(self, y=0, h=H):
        """Put rows y .. y + h on the panel (all of them by default)."""
        if self._fd is not None:
            y, h = max(0, int(y)), int(min(H - max(0, int(y)), h))
            if _HOST_SESSION and _present_sock is not None:
                _present_sock.sendall(_HOST_PRESENT.pack(0, y, W, h))
            else:
                os.write(self._fd, _PRESENT.pack(0, y, W, h, 0, 0))

    def save_ppm(self, path):
        """The screen as a PPM image (used by ./build's check on the Mac)."""
        out = bytearray(b"P6\n%d %d\n255\n" % (W, H))
        fb = bytes(self.fb)
        rgbx = bytearray(W * H * 3)
        rgbx[0::3] = fb[2::4]
        rgbx[1::3] = fb[1::4]
        rgbx[2::3] = fb[0::4]
        with open(path, "wb") as f:
            f.write(out + rgbx)


_screen = None


# ---- Events ----

class Event:
    """A touch or lifecycle event. kind: "down", "move", "up", "key", "focus", "blur" or "quit"."""
    __slots__ = ("kind", "x", "y", "code", "value")

    def __init__(self, kind, x=0, y=0, code=0, value=0):
        self.kind, self.x, self.y, self.code, self.value = kind, x, y, code, value

    down = property(lambda self: self.kind == "down")
    up = property(lambda self: self.kind == "up")
    move = property(lambda self: self.kind == "move")
    focus = property(lambda self: self.kind == "focus")

    def inside(self, x, y, w, h):
        return x <= self.x < x + w and y <= self.y < y + h

    def __repr__(self):
        return f"Event({self.kind}, {self.x}, {self.y})"


_KINDS = {1: "down", 2: "move", 3: "up", 4: "key", 5: "key"}


def _decode(raw):
    _, kind, code, x, y, value = _EVENT.unpack(raw)
    if kind == 7:
        # 4: memory is low, free caches (runtime/open/abi.rs LIFECYCLE_LOW_MEMORY).
        # An unknown value is "other", never "focus" (which means draw again).
        return Event({1: "focus", 2: "blur", 3: "quit", 4: "lowmemory", 5: "appschanged"}.get(value, "other"), value=value)
    return Event(_KINDS.get(kind, "other"), x, y, code, value)


_swallow = False
_home_armed = False


def _home_tap(e):
    """Capture a header gesture, navigating only on release inside Home."""
    global _swallow, _home_armed
    if e.kind in ("blur", "cancel", "focus"):
        _swallow = False
        _home_armed = False
    if _swallow and e.kind in ("move", "up"):
        _home_armed = _home_armed and e.inside(*HOME_BOX)
        if e.up:
            _swallow = False
            if _home_armed:
                home()
            _home_armed = False
        return True
    if e.down:
        _swallow = _screen is not None and _screen._header and e.inside(*HOME_BOX)
        _home_armed = _swallow
        return _swallow
    return False


def events(timeout=None):
    """Touch and lifecycle events, forever. With a timeout (seconds), None is
    yielded whenever that long passes with no event, for clocks and animations.
    Taps on the header's Home button go home without being yielded."""
    if FAKE:
        yield from _fake_events(timeout)
        return
    if _HOST_SESSION:
        import select, socket
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.connect(os.path.join(_HOST_SESSION, "events.sock"))
        p = select.poll()
        p.register(sock.fileno(), select.POLLIN)
        while True:
            if timeout is not None and not p.poll(int(timeout * 1000)):
                yield None
                continue
            raw = b""
            while len(raw) < _EVENT.size:
                chunk = sock.recv(_EVENT.size - len(raw))
                if not chunk:
                    return
                raw += chunk
            e = _decode(raw)
            if e.kind == "quit":
                return
            if _home_tap(e):
                continue
            yield e
    fd = os.open("/dev/violet/events", os.O_RDONLY)
    import select
    p = select.poll()
    p.register(fd, select.POLLIN)
    while True:
        if timeout is not None and not p.poll(int(timeout * 1000)):
            yield None
            continue
        raw = os.read(fd, _EVENT.size)
        if len(raw) < _EVENT.size:
            continue
        e = _decode(raw)
        if e.kind == "quit":
            return
        if _home_tap(e):
            continue
        yield e


def _fake_events(timeout):
    yield Event("focus", value=1)
    spec = os.environ.get("VIOLET_FAKE_EVENTS", "")
    for token in filter(None, spec.split(";")):
        parts = token.strip().split(",")
        if len(parts) == 2:
            x, y = map(int, parts)
            gesture = [Event("down", x, y), Event("up", x, y)]
        elif len(parts) == 3 and parts[0] in ("down", "move", "up"):
            gesture = [Event(parts[0], int(parts[1]), int(parts[2]))]
        elif len(parts) == 1 and parts[0] in ("focus", "blur", "cancel", "lowmemory", "quit"):
            if parts[0] == "quit":
                break
            gesture = [Event(parts[0])]
        else:
            raise ValueError("invalid VIOLET_FAKE_EVENTS token %r" % token)
        for e in gesture:
            if not _home_tap(e):
                yield e
        if timeout is not None:
            yield None
    if timeout is not None:
        for _ in range(3):
            yield None
    out = os.environ.get("VIOLET_FAKE_SCREEN")
    if out and _screen is not None:
        _screen.save_ppm(out)


# ---- The system ----

def sys_command(line):
    """One command to /dev/violet/sys; returns its answer."""
    if FAKE:
        return ""
    if _HOST_SESSION:
        import socket
        global _sys_sock
        if _sys_sock is None:
            _sys_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            _sys_sock.connect(os.path.join(_HOST_SESSION, "sys.sock"))
        data = line.encode()
        _sys_sock.sendall(struct.pack("<I", len(data)) + data)
        hdr = b""
        while len(hdr) < 4:
            chunk = _sys_sock.recv(4 - len(hdr))
            if not chunk:
                return ""
            hdr += chunk
        (rlen,) = struct.unpack("<I", hdr)
        body = b""
        while len(body) < rlen:
            chunk = _sys_sock.recv(rlen - len(body))
            if not chunk:
                break
            body += chunk
        return body.decode(errors="replace").strip()
    fd = os.open("/dev/violet/sys", os.O_RDWR)
    try:
        os.write(fd, (line + "\n").encode())
        return os.read(fd, 4096).decode(errors="replace").strip()
    finally:
        os.close(fd)


def home():
    """Back to the Home screen."""
    sys_command("home")


def ask(cap, timeout=120):
    """Ask the user for 'net', 'mic', 'camera', 'bluetooth' or 'install-apps' (the app must declare it
    in manifest.txt and be on screen), waiting for the answer; True if allowed.
    Call it before the first socket or open of the device: until the user
    answers, those fail with PermissionError rather than wait."""
    if FAKE:
        return True
    import time
    end = time.monotonic() + timeout
    while True:
        said = sys_command("consent " + cap)
        if said != "pending" or time.monotonic() > end:
            return said == "allow"
        time.sleep(0.2)


# ---- The paired Agent's model ----

class AgentError(Exception):
    """A request to the Agent's model failed. `code`: 'unavailable' (no model
    on the Mac, or no Agent), 'offline' (the phone is not connected to the
    Mac), 'busy', 'denied' (the user said no to `llm`), 'too_large',
    'invalid', 'timeout' or 'failed'."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


def _agent_open():
    """A connection to the Agent (/dev/violet/agent: the runtime connects the
    app to the Agent and tells it the app's name). Tests replace this."""
    if FAKE or _HOST_SESSION:
        raise AgentError("unavailable", "The Agent's model is only on the phone.")
    try:
        return os.open("/dev/violet/agent", os.O_RDWR)
    except PermissionError:
        raise AgentError("denied", "This app may not use the Agent's model (manifest 'caps: llm', and the user's yes).")
    except FileNotFoundError:
        raise AgentError("unavailable", "This phone has no Agent model service.")
    except ConnectionRefusedError:
        raise AgentError("unavailable", "The Agent is not running.")


def _write_all(fd, data):
    while data:
        n = os.write(fd, data)
        data = data[n:]


def _read_exact(fd, n):
    out = b""
    while len(out) < n:
        part = os.read(fd, n - len(out))
        if not part:
            raise AgentError("offline", "The Agent closed the connection.")
        out += part
    return out


def _image(img):
    """(type, width, height, bytes) for one image: JPEG or PNG bytes, or a
    (width, height, rgb_bytes) tuple of 8-bit RGB (the Agent scales it down)."""
    if isinstance(img, tuple):
        w, h, data = img
        data = bytes(data)
        if len(data) != w * h * 3:
            raise ValueError("an RGB image needs width * height * 3 bytes")
        return ("rgb", w, h, data)
    data = bytes(img)
    if data[:3] == b"\xff\xd8\xff":
        return ("jpeg", 0, 0, data)
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return ("png", 0, 0, data)
    raise ValueError("an image must be JPEG or PNG bytes, or (width, height, rgb_bytes)")


def llm(prompt, system=None, images=None, schema=None, max_tokens=None, on_status=None):
    """Ask the paired Mac's model (the one Violet Agent builds apps with).
    Needs `caps: llm` in manifest.txt; call violet.ask("llm") first.

    prompt: the question. system: extra instructions for this app's requests.
    images: JPEG/PNG bytes or (width, height, rgb_bytes) tuples, at most 4;
    keep them small, they travel to the Mac. schema: a JSON Schema (a dict);
    the answer is then the parsed JSON value matching it, else the text.
    on_status(message) hears progress. Raises AgentError.

        meal = violet.llm("2 eggs and toast with butter", schema={
            "type": "object", "required": ["kcal", "protein_g", "carbs_g", "fat_g"],
            "properties": {k: {"type": "number"} for k in ("kcal", "protein_g", "carbs_g", "fat_g")}})
    """
    pics = [_image(i) for i in (images or [])]
    header = {"prompt": prompt or ""}
    if system:
        header["system"] = system
    if schema is not None:
        header["schema"] = schema
    if max_tokens:
        header["max_tokens"] = int(max_tokens)
    header["images"] = [{"type": t, "width": w, "height": h, "bytes": len(d)} for t, w, h, d in pics]
    fd = _agent_open()
    try:
        body = json.dumps(header).encode()
        out = struct.pack("<I", len(body)) + body
        for _, _, _, d in pics:
            out += struct.pack("<I", len(d)) + d
        _write_all(fd, out)
        while True:
            (n,) = struct.unpack("<I", _read_exact(fd, 4))
            msg = json.loads(_read_exact(fd, n))
            t = msg.get("t")
            if t == "done":
                return msg.get("json", msg.get("text", "")) if schema is not None else msg.get("text", "")
            if t == "error":
                raise AgentError(msg.get("code", "failed"), msg.get("message", "The Agent could not answer."))
            if t == "status" and on_status:
                on_status(msg.get("message", ""))
    finally:
        os.close(fd)


def _data_dir():
    if FAKE:
        d = os.environ.get("VIOLET_FAKE_DATA") or os.path.join(os.environ.get("TMPDIR", "/tmp"), "violet-data")
        os.makedirs(d, exist_ok=True)
        return d
    if _HOST_SESSION:
        root = os.environ.get("VIOLET_HOST_DATA") or _HOST_SESSION
        d = os.path.join(root, "data")
        os.makedirs(d, exist_ok=True)
        return d
    return "/data"


def _app():
    """This app's name: NAME of /apps/NAME (or /apps/NAME/main.py)."""
    parts = os.path.abspath(sys.argv[0] if sys.argv and sys.argv[0] else "/").split("/")
    return parts[2] if len(parts) > 2 and parts[1] == "apps" else ""


def _key_hash(key):
    h = 0xcbf29ce484222325
    for b in key.encode("utf-8", "surrogatepass"):
        h = ((h ^ b) * 0x100000001b3) & 0xffffffffffffffff
    return "%016x" % h


def _safe_filename(name):
    return bool(name) and name not in (".", "..") and not any(c in name for c in "/\\\0")


def _keepable_filename(name):
    if not _safe_filename(name):
        return False
    try:
        return len(name.encode("utf-8")) <= 255
    except UnicodeEncodeError:
        return False


def _app_key(name, app):
    return name[len(app) + 1:] if name.startswith(app + ".") else name


def _file(name):
    """The file in /data for save(name): an app may keep files only under its
    own name (/data/APP or /data/APP.something), so other names get the
    app's name in front. VioletFS retains names up to 255 UTF-8 bytes.
    Unsafe or longer keys use APP.~ followed by a full 64-bit hash. A key
    beginning with '~' is hashed too, reserving that namespace."""
    if not isinstance(name, str) or not name:
        raise ValueError("violet: storage key must be a nonempty string")
    app = _app()
    if FAKE or not app:
        if len(name) <= 16 and _keepable_filename(name):
            return name
        return "~" + _key_hash(name)
    if not _keepable_filename(app):
        raise ValueError("violet: invalid storage app name")
    if name == app:
        return app
    key = _app_key(name, app)
    full = app + "." + key
    if not key.startswith("~") and _keepable_filename(full):
        return full
    hashed = app + ".~" + _key_hash(key)
    if not _keepable_filename(hashed):
        raise ValueError("violet: invalid storage app name")
    return hashed


def _legacy_file(name):
    """Existing SDK filename, if it was a safe and valid path component."""
    app = _app()
    if FAKE or not app:
        legacy = name[:16]
        return legacy if _keepable_filename(legacy) else None
    if name == app and len(app) <= 16:
        return app if _keepable_filename(app) else None
    key = _app_key(name, app)
    full = app + "." + key
    if len(full) <= 16:
        return full if _keepable_filename(full) else None
    room = 16 - len(app) - 1
    if room < 3:
        return None
    try:
        key.encode("utf-8")
    except UnicodeEncodeError:
        return None
    legacy = app + "." + _key_hash(key)[:room]
    return legacy if _keepable_filename(legacy) else None


def save(name, value):
    """Keep a JSON value across restarts (/data/APP.NAME)."""
    with open(os.path.join(_data_dir(), _file(name)), "w") as f:
        json.dump(value, f, separators=(",", ":"))


def load(name, default=None):
    """What save(name, ...) kept, or default. Older SDK filenames are tried
    if the new filename has never been saved."""
    try:
        directory = _data_dir()
        filename = _file(name)
        try:
            with open(os.path.join(directory, filename)) as f:
                return json.load(f)
        except FileNotFoundError:
            legacy = _legacy_file(name)
            if legacy is not None and legacy != filename:
                with open(os.path.join(directory, legacy)) as f:
                    return json.load(f)
    except (OSError, ValueError):
        pass
    return default


# ---- Semantic UI metadata ----

_MAX_UI_TREE_BYTES = 16 * 1024
_ui_tree_lock = threading.Lock()


def _i32(value):
    return type(value) is int and -(1 << 31) <= value < (1 << 31)


def publish_ui_tree(elements, app=None, *, scroll_y=0, editing=False, searching=False):
    """Publish a semantic snapshot for Agent inspection and tap by label/id.

    Each element is a dict with a unique stable id, role, label, and
    screen-pixel rect [x, y, width, height]. Optional fields are visible,
    enabled, running, lead, package, color (SDK RGB or '#RRGGBB'), and value (string).
    Publish when the layout or content changes. Returns the snapshot's path.
    The running app owns its process-scoped file; fake mode uses its data dir.
    """
    owner = _app()
    local = FAKE or bool(_HOST_SESSION)
    if local:
        owner = app if app is not None else owner or "python"
    elif not owner or (app is not None and app != owner):
        raise ValueError("violet: a UI tree must belong to the running app")
    if not isinstance(owner, str) or not owner or not all(c.isascii() and (c.isalnum() or c in "-_") for c in owner):
        raise ValueError("violet: invalid UI tree app name")
    if not _i32(scroll_y):
        raise ValueError("violet: UI tree scroll_y must be a signed 32-bit integer")
    normalized = []
    seen = set()
    for element in elements:
        if not isinstance(element, dict):
            raise ValueError("violet: UI tree elements must be dicts")
        ident, role, label = (element.get(key) for key in ("id", "role", "label"))
        if not all(isinstance(value, str) for value in (ident, role, label)) or not ident or not role or ident in seen:
            raise ValueError("violet: UI elements need unique nonempty ids and roles and string labels")
        seen.add(ident)
        rect = element.get("rect")
        if not isinstance(rect, (list, tuple)) or len(rect) != 4 or not all(_i32(v) for v in rect) or min(rect[2:]) < 0:
            raise ValueError("violet: UI element rect must be four integers with nonnegative dimensions")
        x, y, w, h = rect
        visible = w > 0 and h > 0 and x < W and y < H and x + w > 0 and y + h > 0
        item = {"id": ident, "role": role, "label": label, "rect": list(rect),
                "visible": visible and bool(element.get("visible", True)),
                "enabled": bool(element.get("enabled", True)),
                "running": bool(element.get("running", False)), "lead": bool(element.get("lead", False))}
        for field in ("package", "value"):
            value = element.get(field)
            if value is not None:
                if not isinstance(value, str):
                    raise ValueError("violet: UI element %s must be a string" % field)
                item[field] = value
        color = element.get("color")
        if color is not None:
            if type(color) is int and 0 <= color <= 0xFFFFFFFF:
                color = "#%06X" % (color & 0xFFFFFF)
            if not isinstance(color, str) or len(color) != 7 or color[0] != "#" or not all(c in "0123456789abcdefABCDEF" for c in color[1:]):
                raise ValueError("violet: UI element color must be SDK RGB or '#RRGGBB'")
            item["color"] = color.upper()
        normalized.append(item)
    tree = {"schema": "violet.ui_tree.v1", "app": owner, "screen": [W, H],
            "scroll_y": scroll_y, "editing": bool(editing), "searching": bool(searching), "elements": normalized}
    body = json.dumps(tree, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(body) > _MAX_UI_TREE_BYTES:
        raise ValueError("violet: UI tree exceeds 16 KiB")
    directory = _data_dir() if local else "/tmp"
    path = os.path.join(directory, ".ui-tree-%s-%d.json" % (owner, os.getpid()))
    next_path = path + ".next"
    with _ui_tree_lock:
        try:
            with open(next_path, "wb") as f:
                f.write(body)
            os.replace(next_path, path)
        except OSError:
            try:
                os.unlink(next_path)
            except OSError:
                pass
            raise
    return path


_audio = None


def play(pcm):
    """Queue 48 kHz stereo 16-bit PCM (bytes) on the speaker."""
    global _audio
    if FAKE:
        return
    if _audio is None:
        try:
            _audio = os.open("/dev/violet/audio", os.O_WRONLY)
        except PermissionError:
            # The app's manifest does not ask for audio-out: no sound, no crash.
            print("violet: no sound (add 'caps: audio-out' to manifest.txt)", flush=True)
            _audio = -1
    if _audio < 0:
        return
    sent = 0
    while sent < len(pcm):
        sent += os.write(_audio, pcm[sent:sent + 16384])


def beep(freq=880, ms=120, volume=0.3):
    """A short tone."""
    import math
    n = 48000 * ms // 1000
    amp = int(32767 * max(0.0, min(1.0, volume)))
    fade = max(1, min(n // 4, 480))
    frames = bytearray()
    step = 2 * math.pi * freq / 48000
    for i in range(n):
        env = min(1.0, i / fade, (n - i) / fade)
        s = int(amp * env * math.sin(step * i))
        frames += struct.pack("<hh", s, s)
    play(bytes(frames))


def log(*args):
    """A line in the phone's log (USB: moto-package open-log)."""
    print(*args, flush=True)


def https_request(method, url, body=b"", content_type="application/octet-stream"):
    """Return (HTTP status, body bytes). Requires the app's network permission.

    DNS, connection and certificate verification failures raise OSError. HTTP
    error responses still carry their status and body. Pass bytes for body.
    """
    if not ask("net"):
        raise PermissionError("network access denied")
    try:
        from _violet_https import request
    except ImportError as error:
        raise OSError("this Python runtime has no Violet HTTPS module") from error
    return request(method, url, content_type, body)


# ---- Crash-safe alternating journal ----

class Journal:
    """Crash-safe persistent state using alternating a/b slots with monotonic sequence numbers.

    A truncated or corrupted write to the active slot falls back to the last valid slot.
    """

    def __init__(self, key, default):
        self.key = key
        self._default = default
        self._slots = (key + "_a", key + "_b")
        self._legacy_slots = (key[:10] + "_a", key[:10] + "_b")
        self._seq = 0
        self._next_slot = 0
        self.data = self.load()

    def _copy(self, val):
        return json.loads(json.dumps(val))

    def _read_slots(self, slots):
        best_seq = -1
        best_val = None
        best_idx = -1
        for idx, slot in enumerate(slots):
            rec = load(slot, None)
            if isinstance(rec, dict) and type(rec.get("seq")) is int and "data" in rec:
                if rec["seq"] > best_seq:
                    best_seq = rec["seq"]
                    best_val = rec["data"]
                    best_idx = idx
        return best_seq, best_val, best_idx

    def load(self):
        best_seq, best_val, best_idx = self._read_slots(self._slots)
        if best_idx < 0 and self._legacy_slots != self._slots:
            best_seq, best_val, best_idx = self._read_slots(self._legacy_slots)
        if best_idx >= 0:
            self._seq = best_seq
            self._next_slot = 1 - best_idx
            self.data = best_val
            return self.data
        self._seq = 0
        self._next_slot = 0
        self.data = self._copy(self._default)
        return self.data

    def save(self, value=None):
        if value is not None:
            self.data = value
        seq = self._seq + 1
        save(self._slots[self._next_slot], {"seq": seq, "data": self.data})
        self._seq = seq
        self._next_slot = 1 - self._next_slot
        return self.data


# ---- Declarative auto-layout UI ----

class _Widget:
    pass


class Label(_Widget):
    def __init__(self, text, size=40, color=None, bold=False, muted=False, center=True, *, id=None):
        self.text = str(text)
        self.id = id
        self.size = size
        self.color = MUTED if muted else (INK if color is None else color)
        self.bold = bold
        self.center = center


class BigNumber(_Widget):
    def __init__(self, text, color=INK, *, id=None):
        self.text = str(text)
        self.id = id
        self.color = color


class Button(_Widget):
    def __init__(self, label, on_tap=None, primary=False, bg=None, ink=None, height=130, size=40, *, id=None, enabled=True):
        self.label = str(label)
        self.id = id
        self.on_tap = on_tap
        self.enabled = bool(enabled)
        self.primary = primary
        self.bg = (ACCENT if primary else PANEL) if bg is None else bg
        self.ink = (BLACK if primary else INK) if ink is None else ink
        self.height = max(120, int(height))
        self.size = size


class Spacer(_Widget):
    def __init__(self, height=24):
        self.height = int(height)


class Canvas(_Widget):
    def __init__(self, height, draw_fn, on_tap=None, *, id=None, label=""):
        self.height = int(height)
        self.draw_fn = draw_fn
        self.on_tap = on_tap
        self.id = id
        self.label = str(label)


class Card(_Widget):
    def __init__(self, *children, bg=PANEL, pad=28, gap=14):
        self.children = [c for c in children if c is not None]
        self.bg = bg
        self.pad = pad
        self.gap = gap


class Row(_Widget):
    def __init__(self, *children, gap=20):
        self.children = [c for c in children if c is not None]
        self.gap = gap


class Column(_Widget):
    def __init__(self, *children, gap=24):
        self.children = [c for c in children if c is not None]
        self.gap = gap


def _fit_size(text, max_w, preferred, bold=True):
    for sz in (preferred, 88, 64, 48, 40, 32, 24):
        if sz <= preferred and text_width(text, sz, bold) <= max_w:
            return sz
    return 24


def _ellipsize(text, max_w, size, bold):
    if text_width(text, size, bold) <= max_w:
        return text
    suffix = "..."
    if text_width(suffix, size, bold) > max_w:
        return ""
    lo, hi = 0, len(text)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if text_width(text[:mid] + suffix, size, bold) <= max_w:
            lo = mid
        else:
            hi = mid - 1
    return text[:lo] + suffix


def _measure(w, avail_w):
    if isinstance(w, Label):
        sz = _fit_size(w.text, avail_w, w.size, w.bold)
        return max(44, int(sz * 1.25))
    if isinstance(w, BigNumber):
        sz = _fit_size(w.text, avail_w, 96, True)
        return max(72, int(sz * 1.2))
    if isinstance(w, Button):
        return w.height
    if isinstance(w, Spacer):
        return w.height
    if isinstance(w, Canvas):
        return w.height
    if isinstance(w, Card):
        inner = avail_w - 2 * w.pad
        hs = [_measure(c, inner) for c in w.children]
        return 2 * w.pad + sum(hs) + w.gap * max(0, len(hs) - 1)
    if isinstance(w, Row):
        n = max(1, len(w.children))
        cw = (avail_w - w.gap * (n - 1)) // n
        return max((_measure(c, cw) for c in w.children), default=0)
    if isinstance(w, Column):
        hs = [_measure(c, avail_w) for c in w.children]
        return sum(hs) + w.gap * max(0, len(hs) - 1)
    return 0


def _leaf(elements, widget, path, role, label, x, y, width, height, **extra):
    rect = (x, y, max(0, width), max(0, height))
    ident = widget.id if widget.id is not None else path
    elements.append({"id": ident, "role": role, "label": label, "rect": rect, **extra})
    return rect, ident, role, label


def _render_widget(scr, w, x, y, width, bg, hits, elements, path):
    if isinstance(w, Label):
        sz = _fit_size(w.text, width, w.size, w.bold)
        h = max(44, int(sz * 1.25))
        label = _ellipsize(w.text, width, sz, w.bold)
        if w.center:
            scr.text_center(x, y, width, label, size=sz, color=w.color, bold=w.bold, bg=bg)
        else:
            scr.text(x, y, label, size=sz, color=w.color, bold=w.bold, bg=bg)
        _leaf(elements, w, path, "label", w.text, x, y, width, h, color=w.color)
        return h
    if isinstance(w, BigNumber):
        sz = _fit_size(w.text, width, 96, True)
        h = max(72, int(sz * 1.2))
        label = _ellipsize(w.text, width, sz, True)
        scr.text_center(x, y, width, label, size=sz, color=w.color, bold=True, bg=bg)
        _leaf(elements, w, path, "value", w.text, x, y, width, h, color=w.color, value=w.text)
        return h
    if isinstance(w, Button):
        sz = _fit_size(w.label, width - 24, w.size, True)
        label = _ellipsize(w.label, width - 24, sz, True)
        scr.button(x, y, width, w.height, label, bg=w.bg, ink=w.ink, size=sz, bold=True)
        enabled = w.enabled and w.on_tap is not None
        hit = _leaf(elements, w, path, "button", w.label, x, y, width, w.height, color=w.bg, enabled=enabled)
        if enabled:
            hits.append((hit, w.on_tap))
        return w.height
    if isinstance(w, Spacer):
        return w.height
    if isinstance(w, Canvas):
        if w.draw_fn is not None:
            w.draw_fn(scr, x, y, width, w.height)
        role = "button" if w.on_tap is not None else "canvas"
        hit = _leaf(elements, w, path, role, w.label, x, y, width, w.height)
        if w.on_tap is not None:
            hits.append((hit, w.on_tap))
        return w.height
    if isinstance(w, Card):
        h = _measure(w, width)
        scr.rect(x, y, width, h, w.bg, radius=28)
        cy = y + w.pad
        inner = width - 2 * w.pad
        for i, c in enumerate(w.children):
            cy += _render_widget(scr, c, x + w.pad, cy, inner, w.bg, hits, elements, f"{path}.{i}") + w.gap
        return h
    if isinstance(w, Row):
        n = max(1, len(w.children))
        cw = (width - w.gap * (n - 1)) // n
        max_h = 0
        for i, c in enumerate(w.children):
            ch = _render_widget(scr, c, x + i * (cw + w.gap), y, cw, bg, hits, elements, f"{path}.{i}")
            if ch > max_h:
                max_h = ch
        return max_h
    if isinstance(w, Column):
        cy = y
        for i, c in enumerate(w.children):
            cy += _render_widget(scr, c, x, cy, width, bg, hits, elements, f"{path}.{i}") + w.gap
        return max(0, cy - y - (w.gap if w.children else 0))
    return 0


class _UI:
    Label = Label
    BigNumber = BigNumber
    Button = Button
    Spacer = Spacer
    Canvas = Canvas
    Card = Card
    Row = Row
    Column = Column

    @staticmethod
    def run(title, state, view_fn, tick=None, bg=BACKGROUND):
        """Run a declarative app with automatic layout, semantic UI metadata,
        and callbacks on release inside the widget originally pressed. Set
        widget id= explicitly when its identity should persist across layout changes."""
        scr = Screen()
        hits = []
        data = state.data if isinstance(state, Journal) else state
        pressed = None
        last_tree = None

        def draw():
            nonlocal pressed, last_tree
            hits.clear()
            elements = [{"id": "navigation.home", "role": "button", "label": "Home", "rect": HOME_BOX}]
            scr.fill(bg)
            scr.header(title)
            root = view_fn(data)
            if root is not None:
                _render_widget(scr, root, 40, 260, W - 80, bg, hits, elements, "root")
            scr.show()
            if pressed is not None and not any(hit == pressed for hit, _ in hits):
                pressed = None
            if elements != last_tree:
                try:
                    publish_ui_tree(elements)
                except (OSError, ValueError) as error:
                    log("violet: UI tree unavailable:", error)
                last_tree = elements

        draw()
        ev_iter = events(timeout=tick) if tick is not None else events()
        for e in ev_iter:
            if e is None:
                draw()
            elif e.focus:
                pressed = None
                draw()
            elif e.kind in ("blur", "cancel", "quit"):
                pressed = None
            elif e.down:
                pressed = next((hit for hit, _ in hits if e.inside(*hit[0])), None)
            elif e.move:
                if pressed is not None and not e.inside(*pressed[0]):
                    pressed = None
            elif e.up:
                hit = pressed
                pressed = None
                if hit is not None and e.inside(*hit[0]):
                    for current, cb in hits:
                        if current == hit:
                            cb()
                            draw()
                            break


ui = _UI()
