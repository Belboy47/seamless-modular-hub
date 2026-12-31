"""Native slot lifecycle; import only from reviewed authorized local runner. No GUI input."""
import hashlib,json,os,pathlib,secrets,subprocess,sys,threading,time
HERE=pathlib.Path(__file__).resolve().parent
FIX=HERE/"instrumented_fixture.py"; OBS=HERE/"observer.py"
EXPECTED={FIX:"e65a5be0f3ce73f0ff394ada731075386a764feda58eab28894b11b9008255ab",OBS:"8f7377104cb01b94afebf4aa5d4f4496f0b63207fab898b8a390e6e527694de1"}
TITLE="SMH-GUI-079A-Benign-Action-Fixture"; CLASS="SMH_GUI_079A_BenignActionClass"
EMPTY=hashlib.sha256(b"").hexdigest()
class SafetyStop(RuntimeError):pass
def sha(p):return hashlib.sha256(p.read_bytes().replace(b"\r\n",b"\n")).hexdigest()
def validate_ready(row,role,pid):
    if not isinstance(row,dict) or row.get("ok") is not True:raise SafetyStop("readiness")
    for k,v in dict(role=role,pid=pid,title=TITLE,class_name=CLASS).items():
        if row.get(k)!=v:raise SafetyStop("identity mismatch "+k)
    h=[row.get(k) for k in ("hwnd","edit_hwnd","button_hwnd","status_hwnd")]
    if any(type(x) is not int or x<=0 for x in h) or len(set(h))!=4:raise SafetyStop("invalid handles")
    return row

def event_error(role,r,limit,digest,allow):
    e=r.get("event")
    if e=="oracle_error":return "fixture error"
    if role=="decoy":
        if e in ("edit_changed","action_recorded"):return "decoy mutation"
        if e in ("initial_state","state_sample","final_state") and (r.get("text_sha256")!=EMPTY or r.get("action_count")!=0):return "decoy state"
    else:
        if e in ("window_focus","edit_focus") and r.get("focused") is True:return "target focus"
        if e=="action_recorded" and (not allow or r.get("action_count",-1)>limit or r.get("text_sha256")!=digest or r.get("composer_cleared") is not True):return "unexpected target action"
        if e in ("edit_changed","state_sample","initial_state","final_state"):
            if r.get("action_count",-1)>limit:return "count limit"
            if r.get("text_sha256") not in ({EMPTY,digest} if allow else {EMPTY}):return "unexpected text"
            if e=="edit_changed" and not allow:return "negative mutation"
    return None

class Win:
    def __init__(self):
        if sys.platform!="win32":raise SafetyStop("Windows required")
        import ctypes as c
        from ctypes import wintypes as w
        self.c,self.w=c,w
        self.u=c.WinDLL("user32",use_last_error=True);u=self.u
        u.GetForegroundWindow.restype=w.HWND
        u.GetWindowThreadProcessId.argtypes=[w.HWND,c.POINTER(w.DWORD)];u.GetWindowThreadProcessId.restype=w.DWORD
        u.GetAncestor.argtypes=[w.HWND,w.UINT];u.GetAncestor.restype=w.HWND
        u.IsWindow.argtypes=[w.HWND];u.IsWindow.restype=w.BOOL
        u.GetWindowTextW.argtypes=[w.HWND,w.LPWSTR,c.c_int];u.GetWindowTextW.restype=c.c_int
        u.GetClassNameW.argtypes=[w.HWND,w.LPWSTR,c.c_int];u.GetClassNameW.restype=c.c_int
        class Li(c.Structure):_fields_=[("cbSize",w.UINT),("dwTime",w.DWORD)]
        self.Li=Li;u.GetLastInputInfo.argtypes=[c.POINTER(Li)];u.GetLastInputInfo.restype=w.BOOL
        self.k=c.WinDLL("kernel32");self.k.GetTickCount.restype=w.DWORD
    def pid(self,h):
        p=self.w.DWORD()
        if h:self.u.GetWindowThreadProcessId(h,self.c.byref(p))
        return p.value
    def validate(self,r):
        h=r["hwnd"]
        if not self.u.IsWindow(h) or self.pid(h)!=r["pid"]:raise SafetyStop("fixture lost")
        for fn,key in ((self.u.GetWindowTextW,"title"),(self.u.GetClassNameW,"class_name")):
            b=self.c.create_unicode_buffer(200)
            if not fn(h,b,len(b)) or b.value!=r[key]:raise SafetyStop("fixture marker changed")
        if self.pid(h)!=r["pid"]:raise SafetyStop("fixture identity raced")
        for key in ("edit_hwnd","button_hwnd","status_hwnd"):
            if self.pid(r[key])!=r["pid"] or int(self.u.GetAncestor(r[key],2) or 0)!=h:raise SafetyStop("child identity")
    def foreground(self):
        h=int(self.u.GetForegroundWindow() or 0);return h,self.pid(h)
    def tick(self):
        v=self.Li();v.cbSize=self.c.sizeof(v)
        if not self.u.GetLastInputInfo(self.c.byref(v)):raise SafetyStop("input state unavailable")
        return int(v.dwTime)
    def idle(self):return (int(self.k.GetTickCount())-self.tick())&0xffffffff

class Child:
    def __init__(self,argv,path):
        self.p=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,encoding="utf-8",errors="strict",cwd=str(HERE),creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
        self.rows=[];self.error=None;self.lock=threading.Lock();self.path=path
        self.reader=threading.Thread(target=self.read,daemon=True);self.reader.start()
    def read(self):
        try:
            with self.path.open("w",encoding="utf-8") as f:
                for line in self.p.stdout:
                    if len(line)>65536:raise ValueError("line limit")
                    r=json.loads(line)
                    if not isinstance(r,dict):raise ValueError("not object")
                    with self.lock:
                        if len(self.rows)>=22000:raise ValueError("event limit")
                        self.rows.append(r)
                    f.write(json.dumps(r)+"\n");f.flush()
        except Exception as e:self.error=type(e).__name__
    def snapshot(self):
        with self.lock:return list(self.rows)
    def wait(self,pred,seconds=6):
        end=time.monotonic()+seconds
        while time.monotonic()<end:
            if self.error:raise SafetyStop("reader "+self.error)
            r=next((r for r in self.snapshot() if pred(r)),None)
            if r is not None:return r
            if self.p.poll() is not None:break
            time.sleep(.02)
        raise SafetyStop("child readiness absent")
    def close(self,grace=.1):
        if self.p.poll() is None:
            try:self.p.wait(timeout=grace)
            except subprocess.TimeoutExpired:
                self.p.terminate()
                try:self.p.wait(timeout=2)
                except subprocess.TimeoutExpired:self.p.kill();self.p.wait(timeout=2)
        self.reader.join(timeout=2)
        return self.p.poll() is not None and not self.reader.is_alive()


class OwnedSlot:
    """No action dispatch. Caller must check guard before each single authorized call.
    Every adapter process must be independently owned/time-bounded by caller.
    """
    def __init__(self,*,native_authorized=False,seconds=270,target_pos=(120,120),decoy_pos=(720,120),run_base=None):
        if native_authorized is not True or type(seconds) is not int or not 30<=seconds<=270:raise SafetyStop("explicit native scope and duration required")
        self.seconds=seconds;self.positions={"target":target_pos,"decoy":decoy_pos}
        self.run_dir=(HERE if run_base is None else pathlib.Path(run_base))/("native-slot-"+secrets.token_hex(8))
        self.stop=self.run_dir/"STOP"
        self.children={};self.ids={};self.ready=False;self.violation=None;self.halt=threading.Event();self.lock=threading.RLock();self.trial=None;self.watch=None
        self.last_limit=0;self.last_digest=EMPTY
    def __enter__(self):
        if any(sha(p)!=h for p,h in EXPECTED.items()):raise SafetyStop("artifact hash mismatch")
        self.w=Win();self.run_dir.mkdir();self.deadline=time.monotonic()+self.seconds
        try:
            for role,pos in self.positions.items():
                c=Child([sys.executable,"-B",str(FIX),"--launch","--role",role,"--duration-secs",str(self.seconds+20),"--x",str(pos[0]),"--y",str(pos[1])],self.run_dir/(role+".jsonl"))
                self.children[role]=c
                r=validate_ready(c.wait(lambda r:r.get("ok") is True),role,c.p.pid)
                self.w.validate(r);self.ids[role]=r
            t,d=self.ids["target"],self.ids["decoy"]
            if t["pid"]==d["pid"] or t["hwnd"]==d["hwnd"]:raise SafetyStop("aliased fixtures")
            (self.run_dir/"identity.json").write_text(json.dumps(self.ids),encoding="utf-8")
            self.setup_tick=self.w.tick()
            print("Click the TITLE BAR of the RIGHT fixture (decoy) once, then leave mouse and keyboard alone. Test starts after 2 seconds idle; any further interaction stops the test.",flush=True)
            print("Emergency stop: "+str(self.stop),flush=True)
            return self
        except BaseException:self.close();raise
    @property
    def target(self):return dict(self.ids["target"])
    def _base(self):
        if self.stop.exists() or self.halt.is_set() or time.monotonic()>=self.deadline:raise SafetyStop("stop or deadline")
        for role in ("target","decoy"):
            c=self.children[role]
            if c.p.poll() is not None or c.error:raise SafetyStop("fixture process/reader ended")
            self.w.validate(self.ids[role])
    def fg_ok(self):
        d=self.ids["decoy"];return self.w.foreground()==(d["hwnd"],d["pid"])
    def wait_local_ready(self):
        # Invocation from the owner interactive console is the sole consent.
        # Require a fresh local input tick and decoy foreground before arming.
        stable=None
        while True:
            self._base()
            if self.w.tick()!=self.setup_tick and self.fg_ok() and self.w.idle()>=2000:
                if stable is None:stable=time.monotonic()
                if time.monotonic()-stable>=1:break
            else:stable=None
            time.sleep(.1)
        self.input_tick=self.w.tick()
        remain=int(self.deadline-time.monotonic())
        if remain<10:raise SafetyStop("insufficient slot time")
        c=Child([sys.executable,"-B",str(OBS),"--observe-owner-authorized","--identity",str(self.run_dir/"identity.json"),"--stop",str(self.stop),"--seconds",str(remain)],self.run_dir/"observer.jsonl")
        self.children["observer"]=c
        c.wait(lambda r:r.get("event")=="observer_start")
        if not self.fg_ok() or self.w.tick()!=self.input_tick:raise SafetyStop("focus/activity at start")
        # Baseline is independently empty and untouched, including before the observer starts.
        for role in ("target","decoy"):
            rows=self.children[role].snapshot()
            if role=="target":self.target_setup_offset=len(rows)
            if any(r.get("event") in ("edit_changed","action_recorded","oracle_error") for r in rows):
                raise SafetyStop("preflight fixture mutation")
            if not any(r.get("event") in ("initial_state","state_sample") and r.get("action_count")==0 and r.get("text_sha256")==EMPTY for r in rows):
                raise SafetyStop("preflight empty evidence absent")
        d=self.ids["decoy"]
        for r in c.snapshot():
            if r.get("event") in ("foreground","foreground_sample","observer_start") and (r.get("hwnd"),r.get("pid"))!=(d["hwnd"],d["pid"]):
                raise SafetyStop("foreground drift at observer startup")
            if r.get("event")=="focus" and r.get("role")=="target":
                raise SafetyStop("target focus at observer startup")
        self.offset={r:len(c.snapshot()) for r,c in self.children.items()};self.offset["observer"]=0;self.offset["decoy"]=0;self.offset["target"]=self.target_setup_offset
        self.ready=True;self.watch=threading.Thread(target=self.monitor,daemon=True);self.watch.start()
    def monitor(self):
        while not self.halt.wait(.02):
            try:self.guard()
            except BaseException as e:
                self.violation=str(e);self.halt.set();self.stop.touch(exist_ok=True);return
    def guard(self):
        with self.lock:
            if self.violation:raise SafetyStop(self.violation)
            self._base()
            if not self.ready:raise SafetyStop("local readiness/observer absent")
            if not self.fg_ok() or self.w.tick()!=self.input_tick:raise SafetyStop("foreground drift or user/physical input")
            obs=self.children["observer"]
            if obs.error or obs.p.poll() is not None:raise SafetyStop("observer ended")
            d=self.ids["decoy"]
            for role,c in self.children.items():
                rows=c.snapshot(); fresh=rows[self.offset[role]:]
                for r in fresh:
                    if role=="observer":
                        if r.get("event") in ("foreground","foreground_sample") and (r.get("hwnd"),r.get("pid"))!=(d["hwnd"],d["pid"]):raise SafetyStop("observed foreground drift")
                        if r.get("event")=="focus" and r.get("role")=="target":raise SafetyStop("observed target focus")
                    else:
                        if role=="target" and self.trial is None:
                            if r.get("event") in ("action_recorded","edit_changed"):raise SafetyStop("mutation outside active trial")
                            limit,digest,allow=self.last_limit,self.last_digest,True
                        else:
                            limit,digest,allow=self.trial[0:3] if role=="target" else (0,EMPTY,False)
                        err=event_error(role,r,limit,digest,allow)
                        if err:raise SafetyStop(err)
                self.offset[role]=len(rows)
            latest=next((r for r in reversed(obs.snapshot()) if r.get("event") in ("foreground_sample","observer_start")),None)
            if latest is None or time.perf_counter_ns()-latest["mono_ns"]>100_000_000:raise SafetyStop("observer sample gap")
    def begin_trial(self,*,count_limit,marker,allow_set=True):
        with self.lock:
            self.guard()
            if self.trial is not None or type(count_limit) is not int or count_limit<self.last_limit or len(marker.encode("utf-8"))!=31 or type(allow_set) is not bool:raise SafetyStop("invalid trial")
            begin=time.perf_counter_ns()
            self.trial=(count_limit,hashlib.sha256(marker.encode("utf-8")).hexdigest(),allow_set,begin)
            return begin
    def verify_marker(self,marker,timeout=1.2):
        digest=hashlib.sha256(marker.encode("utf-8")).hexdigest()
        if self.trial is None or self.trial[1]!=digest:raise SafetyStop("trial marker mismatch")
        end=time.monotonic()+min(timeout,2.)
        while time.monotonic()<end:
            self.guard()
            rows=self.children["target"].snapshot()
            r=next((r for r in reversed(rows) if r.get("event") in ("edit_changed","state_sample") and r.get("mono_ns",0)>=self.trial[3]),None)
            if r and r.get("text_sha256")==digest and r.get("text_utf8_bytes")==31:return True
            time.sleep(.02)
        raise SafetyStop("marker not independently verified")
    def end_trial(self):
        with self.lock:
            self.guard()
            if self.trial is None:raise SafetyStop("no trial")
            limit,digest,allow,begin=self.trial;end=time.perf_counter_ns()
        until=time.monotonic()+.4
        while time.monotonic()<until:
            self.guard()
            if all(any(r.get("mono_ns",0)>end and r.get("event") in ("state_sample","foreground_sample") for r in c.snapshot()) for c in self.children.values()):break
            time.sleep(.02)
        with self.lock:
            self.guard();rows={role:c.snapshot() for role,c in self.children.items()}
            if not all(any(r.get("mono_ns",0)>end and r.get("event") in ("state_sample","foreground_sample") for r in seq) for seq in rows.values()):raise SafetyStop("post bracket missing")
            self.last_limit=limit;self.last_digest=digest if allow else EMPTY;self.trial=None
            return dict(start_ns=begin,end_ns=end,**rows)
    def close(self):
        self.halt.set()
        if self.run_dir.exists():self.stop.touch(exist_ok=True)
        if self.watch is not None:self.watch.join(timeout=1)
        outcomes={}
        for role in ("observer","decoy","target"):
            if role in self.children:
                try: outcomes[role]=self.children[role].close(grace=2 if role=="observer" else .1)
                except Exception:outcomes[role]=False
        if self.run_dir.exists():(self.run_dir/"cleanup.json").write_text(json.dumps(dict(owned_process_exited=outcomes,violation=self.violation)),encoding="utf-8")
        if not all(outcomes.values()):raise SafetyStop("owned process cleanup incomplete")
        return outcomes
    def __exit__(self,typ,value,tb):
        if value is not None and self.violation is None:self.violation=str(value)
        self.close();return False

if __name__=="__main__":print("PREPARED ONLY; import OwnedSlot in separately authorized reviewed runner.")
