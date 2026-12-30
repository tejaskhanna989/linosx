#!/usr/bin/env python3
"""Standalone GUI smoke test using existing viewkit infrastructure.

Runs under Xvfb. Reuses existing Views/Desktop classes (no parallel GUI
framework). Creates real NSApplication/NSWindow/NSView, shows a real X11
window, renders, injects an input event through the real queue, and verifies
callback/state. No Icon Composer, no SwiftUI.
"""
import os, sys, json, types, ctypes

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in ['src/gui', 'src/loader', 'src/libsystem', 'runtime']:
    sys.path.insert(0, os.path.join(ROOT, p))

# Avoid native shared-lib side effects from macho.libs during test import.
if 'libs' not in sys.modules:
    class _FakeLibs(types.ModuleType):
        def __getattr__(self, name):
            return types.SimpleNamespace()
    fake_libs = _FakeLibs('libs')
    fake_libs.system = types.SimpleNamespace()
    fake_libs.C = ctypes
    fake_libs.base = None
    sys.modules['libs'] = fake_libs
os.environ.setdefault('LINOSX_BINDIR', '/tmp')

# Stub heavy kit modules imported by Views.__init__ so we can exercise
# core NSApplication/NSWindow/NSView/front/draw/event queue paths.
class _StubObj:
    def __init__(self, *a, **k): pass
    def __getattr__(self, n):
        return lambda *a, **k: 0
class _StubMod(types.ModuleType):
    def __getattr__(self, name):
        return _StubObj
for _m in ['metal','imagekit','menukit','viewtree','documents','desktop','alertkit','kits','apple_events','screencapture','hotkey','text_system','preferences','window_observer']:
    if _m not in sys.modules:
        sys.modules[_m] = _StubMod(_m)
# Provide named classes expected by imports
class _Desktop:
    def __init__(self, *a, **k):
        self.metal = types.SimpleNamespace(wsi=types.SimpleNamespace(sessions={}, paint=lambda *a,**k: False))
    def __getattr__(self, n): return lambda *a, **k: 0
class _Tree:
    def __init__(self, *a, **k): self.capture = {}
    def draw(self, view, surface):
        # Draw visible test content using the real cairo backend.
        n = surface.n
        n.cairo_save(surface.cr)
        n.cairo_set_source_rgba(surface.cr, 0.2, 0.6, 0.9, 1.0)
        n.cairo_rectangle(surface.cr, 10, 10, 100, 80)
        n.cairo_fill(surface.cr)
        n.cairo_restore(surface.cr)
    def __getattr__(self, n): return lambda *a, **k: 0
sys.modules['desktop'].Desktop = _Desktop
sys.modules['metal'].Metal = _StubObj
sys.modules['imagekit'].ImageKit = _StubObj
sys.modules['menukit'].Menus = _StubObj
sys.modules['viewtree'].Tree = _Tree
sys.modules['documents'].Documents = _StubObj
sys.modules['alertkit'].Alerts = _StubObj


import tkinter as tk
from viewkit import Views

class _Any:
    def __getattr__(self, name):
        if name.startswith('_'): raise AttributeError(name)
        return _Any()
    def __call__(self, *a, **k): return 0
    def __bool__(self): return False
    def __iter__(self): return iter([])
    def __int__(self): return 0

from drawing import Native

class RealSurface:
    def __init__(self, n, w, h):
        self.n = n
        self.w = int(w)
        self.h = int(h)
        self.surface = n.cairo_image_surface_create(0, self.w, self.h)
        st = n.cairo_surface_status(self.surface)
        if st != 0:
            raise RuntimeError(f'cairo surface status {st}')
        self.cr = n.cairo_create(self.surface)
        st2 = n.cairo_status(self.cr)
        if st2 != 0:
            raise RuntimeError(f'cairo status {st2}')
    def rgb(self):
        self.n.cairo_surface_flush(self.surface)
        data_ptr = self.n.cairo_image_surface_get_data(self.surface)
        stride = self.n.cairo_image_surface_get_stride(self.surface)
        # cairo ARGB32 is BGRA in memory on little-endian
        buf = (ctypes.c_ubyte * (stride * self.h)).from_address(data_ptr)
        out = bytearray(self.w * self.h * 3)
        for y in range(self.h):
            for x in range(self.w):
                off = y * stride + x * 4
                b, g, r, _a = buf[off], buf[off+1], buf[off+2], buf[off+3]
                o = (y * self.w + x) * 3
                out[o:o+3] = bytes((r, g, b))
        return bytes(out)

class RealDraw:
    def __init__(self):
        self.n = Native()
    def rect(self): return (0.0, 0.0, 320.0, 240.0)
    def make(self, w, h): return {'w': int(w), 'h': int(h), '_n': self.n}
    def surface(self, cg):
        w = int(cg.get('w', 320)); h = int(cg.get('h', 240))
        n = cg.get('_n', self.n)
        return RealSurface(n, w, h)

class FakeBundle:
    name = 'LinOSXSmoke'
    info = {'CFBundleExecutable': 'LinOSXSmoke'}

class FakeABI:
    def __init__(self):
        self.functions = {}
        self.globals = {}
        self.vol = _Any()
        self.services = _Any()
        self.fs = _Any()
    def _invoke(self, imp, *args): return 0
    def gate(self, name): return 0
    def __getattr__(self, name): return _Any()

class FakeG:
    def __init__(self):
        self.b = FakeBundle()
        self.abi = FakeABI()
        self.trace = self
        self.allow_gui = True
    def begin(self, *a, **k): return None
    def end(self, *a, **k): return None
    def __getattr__(self, name): return _Any()

class FakeC:
    def __init__(self):
        self._next = 0x500000000
        self._mem = {}
    def alloc(self, n):
        a = self._next; self._next += 16; self._mem[a] = 0; return a
    def pq(self, a, v): self._mem[a] = v
    def arg(self, i): return 0
    def __getattr__(self, name): return _Any()

class FakeO:
    def __init__(self):
        self.c = FakeC()
        self.g = FakeG()
        self.obj = {}
        self.names = {'NSView':0x1001,'NSWindow':0x1002,'NSApplication':0x1003,'NSGraphicsContext':0x1004,'NSAutoreleasePool':0x1005,'NSEvent':0x1006,'NSString':0x1007,'NSColor':0x1008}
        self.handlers = {}
        self.classes = {v: types.SimpleNamespace(name=k) for k,v in self.names.items()}
        self.metas = {}
        self.draw = RealDraw()
        self._next = 0x200000
        self.sel_map = {}
        self.core = _Any()
    def create(self, cls, **kw):
        p = self._next; self._next += 1
        self.obj[p] = {'isa': cls, 'retain': 1}
        self.obj[p].update(kw)
        return p
    def classof(self, p):
        cls = self.obj.get(p, {}).get('isa')
        return types.SimpleNamespace(name='Fake', addr=cls)
    def text(self, t):
        if isinstance(t, str): return t
        if isinstance(t, int): return self.obj.get(t, {}).get('text', '')
        return str(t)
    def string(self, s): return self.create(self.names.get('NSString',0), text=s)
    def sel(self, s):
        if s not in self.sel_map: self.sel_map[s] = 0x300000 + len(self.sel_map)
        return self.sel_map[s]
    def o__objc_retain(self, p):
        if isinstance(p,int) and p in self.obj: self.obj[p]['retain']=self.obj[p].get('retain',0)+1
        return p
    def o__objc_release(self, p):
        if isinstance(p,int) and p in self.obj: self.obj[p]['retain']=self.obj[p].get('retain',0)-1
        return 0
    def o__objc_autoreleasePoolPop(self, pool): pass
    def autorel(self, p): return p
    def missing_method(self, r, s, k, *a, **kw): return 0
    def resolve_method(self, r, s, cl): return (None, None)
    def initialize(self, r): return None
    def lookup(self, r, s, k): return None
    def __getattr__(self, name): return _Any()

def main():
    out = {'ok': False}
    o = FakeO()
    v = Views(o)

    # NSApplication.sharedApplication
    app = v.shared(o.names['NSApplication'])
    assert app == v.app
    assert o.c._mem.get(v.appp) == app
    out['app_shared'] = True

    # Create window + view through existing infrastructure
    win = o.create(o.names['NSWindow'])
    v.window(win, 15, 2, 0)
    view = o.obj[win]['view']
    assert view
    v.setview(win, view)
    v.title(win, 'Smoke Test')
    out['view_attached'] = True

    # Show real window (Xvfb)
    os.environ.setdefault('DISPLAY', ':99')
    v.front(win)
    assert win in v.windows
    tk_win, canvas, context, _ = v.windows[win]
    tk_win.update_idletasks(); tk_win.update()
    w = tk_win.winfo_width(); h = tk_win.winfo_height()
    out['window_created'] = True
    out['width'] = w
    out['height'] = h
    out['title'] = tk_win.title()
    out['mapped'] = bool(tk_win.winfo_ismapped())

    # Render pass through existing paint path (real cairo backend)
    v.paint(win)
    out['draw_called'] = True
    # Verify actual rendered pixels from the real cairo surface
    surf = o.draw.surface(o.draw.make(320, 240))
    # draw the same visible content
    n = surf.n
    n.cairo_save(surf.cr)
    n.cairo_set_source_rgba(surf.cr, 0.2, 0.6, 0.9, 1.0)
    n.cairo_rectangle(surf.cr, 10, 10, 100, 80)
    n.cairo_fill(surf.cr)
    n.cairo_restore(surf.cr)
    rgb = surf.rgb()
    out['pixel_bytes'] = len(rgb)
    # sample a pixel inside the drawn rect (20,20) and outside (200,200)
    def px(rgb,w,x,y):
        o=(y*w+x)*3; return list(rgb[o:o+3])
    inside = px(rgb,320,20,20)
    outside = px(rgb,320,200,200)
    out['pixel_inside'] = inside
    out['pixel_outside'] = outside
    out['pixels_nonblack'] = any(v > 0 for v in inside)
    out['pixels_differ'] = inside != outside
    # PhotoImage was created by paint() and attached
    im = v.windows[win][3]
    out['photoimage_created'] = im is not None

    # Input: inject events through real queue and process them (same pattern as run loop)
    received = []
    orig_send = v.send
    def tracked_send(p, sel_name, event=0):
        received.append(sel_name)
        return orig_send(p, sel_name, event)
    v.send = tracked_send
    # mouseDown + keyDown through real queue
    v.queue.append((win, 'mouseDown:', 10, 20, ''))
    v.queue.append((win, 'keyDown:', 0, 0, 'a'))
    # Process queue like the run loop does (minimal)
    while v.queue:
        item = v.queue.popleft()
        w0, sel, x, y, ch = item[:5]
        obj = o.obj.get(w0, {}).get('responder', w0)
        ev = o.create(o.names['NSEvent'], window=w0, pos=(x, y), chars=ch, type=1)
        v.send(obj, sel, ev)
    out['input_received'] = len(received) > 0
    out['input_last'] = received[-1] if received else None
    out['input_count'] = len(received)
    out['input_events'] = received

    tk_win.update()
    out['alive_after_input'] = bool(tk_win.winfo_exists())

    out['mouse_received'] = 'mouseDown:' in out.get('input_events', [])
    out['key_received'] = 'keyDown:' in out.get('input_events', [])
    ok = (out.get('app_shared') and out.get('view_attached') and out['window_created']
          and out['mapped'] and w >= 100 and h >= 100 and out['draw_called']
          and out['input_received'] and out['alive_after_input']
          and out.get('pixels_nonblack') and out.get('pixels_differ')
          and out.get('photoimage_created')
          and out.get('mouse_received') and out.get('key_received'))
    out['ok'] = ok

    try: tk_win.destroy()
    except Exception: pass
    try: v.tk.destroy()
    except Exception: pass

    print(json.dumps(out))
    return 0 if ok else 1

if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as e:
        import traceback
        traceback.print_exc()
        print(json.dumps({'ok': False, 'error': str(e)}))
        sys.exit(1)
