"""Independent observer. Never execute the Windows path without separate authorization."""
from __future__ import annotations
import argparse, json, time, pathlib, sys

def validate_identity(obj):
    if not isinstance(obj, dict) or set(obj) != {"target","decoy"}:
        raise ValueError("need exactly target and decoy")
    for name, entry in obj.items():
        if entry.get("role") != name or entry.get("title") != "SMH-GUI-079A-Benign-Action-Fixture" or entry.get("class_name") != "SMH_GUI_079A_BenignActionClass":
            raise ValueError("identity marker mismatch")
        for key in ("pid","hwnd","edit_hwnd","button_hwnd","status_hwnd"):
            if type(entry.get(key)) is not int or entry[key] <= 0:
                raise ValueError("invalid identity")
        if len({entry[k] for k in ("hwnd","edit_hwnd","button_hwnd","status_hwnd")}) != 4:
            raise ValueError("nonunique handles")
    if obj["target"]["pid"] == obj["decoy"]["pid"] or obj["target"]["hwnd"] == obj["decoy"]["hwnd"]:
        raise ValueError("decoy must be independently owned")
    return obj

def observe(ids, seconds, stop):
    # This code is NOT executed during preflight.
    import ctypes as c
    from ctypes import wintypes as w
    u=c.WinDLL("user32",use_last_error=True)
    u.GetForegroundWindow.restype=w.HWND
    u.GetWindowThreadProcessId.argtypes=[w.HWND,c.POINTER(w.DWORD)]
    u.GetWindowThreadProcessId.restype=w.DWORD
    u.GetAncestor.argtypes=[w.HWND,w.UINT]
    u.GetAncestor.restype=w.HWND
    u.GetClassNameW.argtypes=[w.HWND,w.LPWSTR,c.c_int]
    u.GetClassNameW.restype=c.c_int
    u.IsWindow.argtypes=[w.HWND];u.IsWindow.restype=w.BOOL
    def pid(hwnd):
        out=w.DWORD()
        if hwnd: u.GetWindowThreadProcessId(hwnd,c.byref(out))
        return out.value
    for e in ids.values():
        if not u.IsWindow(e["hwnd"]) or pid(e["hwnd"]) != e["pid"]:
            raise RuntimeError("fixture no longer valid")
        buf=c.create_unicode_buffer(100)
        if not u.GetClassNameW(e["hwnd"],buf,len(buf)) or buf.value != e["class_name"]:
            raise RuntimeError("fixture class changed")
        for k in ("edit_hwnd","button_hwnd","status_hwnd"):
            if pid(e[k]) != e["pid"] or u.GetAncestor(e[k],2) != e["hwnd"]:
                raise RuntimeError("fixture child identity mismatch")
    callback_t=c.WINFUNCTYPE(None,w.HANDLE,w.DWORD,w.HWND,w.LONG,w.LONG,w.DWORD,w.DWORD)
    u.SetWinEventHook.argtypes=[w.DWORD,w.DWORD,w.HMODULE,callback_t,w.DWORD,w.DWORD,w.DWORD]
    u.SetWinEventHook.restype=w.HANDLE
    u.UnhookWinEvent.argtypes=[w.HANDLE];u.UnhookWinEvent.restype=w.BOOL
    u.PeekMessageW.argtypes=[c.POINTER(w.MSG),w.HWND,w.UINT,w.UINT,w.UINT];u.PeekMessageW.restype=w.BOOL
    u.TranslateMessage.argtypes=[c.POINTER(w.MSG)]
    u.DispatchMessageW.argtypes=[c.POINTER(w.MSG)];u.DispatchMessageW.restype=c.c_ssize_t
    events=0
    overflow=False
    def emit(kind,hwnd,**extra):
        nonlocal events,overflow
        if events>=20000:
            overflow=True
            return
        events+=1
        native=int(hwnd or 0)
        root=int(u.GetAncestor(hwnd,2) or 0) if hwnd else 0
        p=pid(hwnd)
        role=next((r for r,e in ids.items() if root==e["hwnd"] and p==e["pid"]),None)
        # Never read titles or control values; focus events only for owned fixtures.
        if kind=="focus" and role is None: return
        print(json.dumps(dict(event=kind,mono_ns=time.perf_counter_ns(),hwnd=native,pid=p,root=root,role=role,**extra)),flush=True)
    @callback_t
    def cb(hook,event,hwnd,obj,child,thread,event_ms):
        emit("foreground" if event==3 else "focus",hwnd, event_ms=event_ms)
    hooks=[]
    try:
        for ev in (3,0x8005):
            h=u.SetWinEventHook(ev,ev,None,cb,0,0,0)
            if not h: raise RuntimeError("foreground/focus hook unavailable")
            hooks.append(h)
        emit("observer_start",u.GetForegroundWindow())
        msg=w.MSG()
        until=time.monotonic()+seconds
        next_sample=time.monotonic()
        while time.monotonic()<until and not stop.exists() and not overflow:
            while u.PeekMessageW(c.byref(msg),None,0,0,1):
                if msg.message==0x0012: raise RuntimeError("observer message pump quit")
                u.TranslateMessage(c.byref(msg));u.DispatchMessageW(c.byref(msg))
            now=time.monotonic()
            if now>=next_sample:
                emit("foreground_sample",u.GetForegroundWindow());next_sample=now+.02
            time.sleep(.005)
        while u.PeekMessageW(c.byref(msg),None,0,0,1):
            u.TranslateMessage(c.byref(msg));u.DispatchMessageW(c.byref(msg))
        # Summary outside bounded event output; marks overflow instead of omission.
        native=int(u.GetForegroundWindow() or 0)
        print(json.dumps({"event":"observer_end","mono_ns":time.perf_counter_ns(),"hwnd":native,"pid":pid(native),"root":int(u.GetAncestor(native,2) or 0),"overflow":overflow,"stop_seen":stop.exists()}),flush=True)
        return 1 if overflow else 0
    finally:
        for h in hooks: u.UnhookWinEvent(h)

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--observe-owner-authorized",action="store_true")
    p.add_argument("--identity",type=pathlib.Path)
    p.add_argument("--stop",type=pathlib.Path)
    p.add_argument("--seconds",type=float,default=60)
    a=p.parse_args()
    if not a.observe_owner_authorized:
        print("PREPARED ONLY: foreground observer not executed");return 0
    if sys.platform!="win32" or a.identity is None or a.stop is None or not 1<=a.seconds<=300:
        p.error("explicit Windows identity, stop and bounded duration required")
    return observe(validate_identity(json.loads(a.identity.read_text(encoding="utf-8"))),a.seconds,a.stop)
if __name__=="__main__": raise SystemExit(main())
