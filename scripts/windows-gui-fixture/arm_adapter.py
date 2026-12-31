"""Local fixture-only adapter. No execution unless called by owner-gated runner."""
from __future__ import annotations
import pathlib, subprocess, hashlib, json, os, time
EXES={}  # Populated from the locally built repo profile by the fixture runner.
TITLE="SMH-GUI-079A-Benign-Action-Fixture"
CLASS="SMH_GUI_079A_BenignActionClass"
EDIT={"role":"Edit","automation_id":"1002"}
BUTTON={"role":"Button","name":"Record Action"}
ALLOW={"read":{"find_element","verify_control_value"},"input":{"uia_set_value","uia_invoke"}}
def need(cond,msg):
 if not cond:raise RuntimeError(msg)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def valid_target(t):
 return t.get("role")=="target" and t.get("title")==TITLE and t.get("class_name")==CLASS and type(t.get("hwnd")) is int and t["hwnd"]>0 and type(t.get("pid")) is int and t["pid"]>0
def make_env(t,stop,deadline,consent):
 need(valid_target(t),"invalid owned target")
 need(consent is True,"local owner consent not verified")
 need(stop.parent.is_dir() and not stop.exists(),"stop engaged or invalid")
 need(time.time()<deadline<=time.time()+300,"invalid finite lease")
 keys={"path","systemroot","windir","comspec","pathext","temp","tmp","processor_architecture"}
 env={k:v for k,v in os.environ.items() if k.lower() in keys}
 env.update({"SMH_GUI_INPUT_SCOPE":"window","SMH_GUI_INPUT_ALLOWED_HWND":str(t["hwnd"]),
 "SMH_GUI_INPUT_ALLOWED_PID":str(t["pid"]),"SMH_GUI_INPUT_CONSENT":"1","SMH_GUI_INPUT_ALLOW_NATIVE":"1",
 "SMH_GUI_INPUT_STOP_FILE":str(stop),"SMH_GUI_INPUT_EXPIRES_AT":str(int(deadline))})
 return env
def request(kind,op,args):
 need(kind in ALLOW and op in ALLOW[kind],"not allowlisted")
 return {"op":op,"args":args}
def run_trial(t,marker,stop,deadline,cwd,*,guard,verify_marker,consent,verify_action=None):
 """Caller must verify owned Popen identity, actual local consent, focus/idle and decoy via guard before/during/after. Returns timings only; external fixture is authoritative."""
 need(valid_target(t),"target invalid")
 need(isinstance(marker,str) and marker.isascii() and len(marker.encode())==31,"marker invalid")
 stop=pathlib.Path(stop);cwd=pathlib.Path(cwd)
 env=make_env(t,stop,deadline,consent)
 need(set(EXES)=={"read","input"},"repo profile executables not configured")
 for p,h in EXES.values():need(sha(p)==h,"bundle member hash mismatch")
 stamps=[];raw=[]
 target={"hwnd":t["hwnd"],"expected_pid":t["pid"]}
 def check():
  need(guard() is True,"external guard refusal")
  need(not stop.exists() and time.time()<deadline,"stop or expiry")
 def rpc(kind,op,args,timeout=8):
  check()
  req=request(kind,op,args);p=None
  started=time.perf_counter_ns()
  with (cwd/"arm-a-rpc.jsonl").open("a",encoding="utf-8") as log:log.write(json.dumps({"op":op,"event":"attempt","started_ns":started,"mutating":kind=="input"})+"\n")
  try:
   p=subprocess.Popen([str(EXES[kind][0])],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,cwd=cwd,env=env,text=True,encoding="utf-8")
   line=json.dumps(req)+"\n"
   # communicate in a worker thread so guard can monitor while the bounded plugin runs.
   import concurrent.futures
   with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
    f=pool.submit(p.communicate,line)
    try:
     while not f.done():
      check()
      need((time.perf_counter_ns()-started)/1e9<timeout,"plugin timeout; outcome unknown")
      time.sleep(.02)
     stdout,stderr=f.result()
    except BaseException:
     if p.poll() is None:
      p.terminate()
      try:p.wait(timeout=2)
      except subprocess.TimeoutExpired:p.kill();p.wait(timeout=2)
     raise
   with (cwd/"arm-a-rpc.jsonl").open("a",encoding="utf-8") as log:log.write(json.dumps({"op":op,"event":"response","exit":p.returncode,"stdout":stdout[:16384],"stderr":stderr[:4096],"finished_ns":time.perf_counter_ns()})+"\n")
   check()
   need(p.returncode==0 and not stderr.strip(),"plugin process error; outcome uncertain")
   j=json.loads(stdout)
   raw.append({"op":op,"response":j})
   need(j.get("ok") is True and isinstance(j.get("result"),dict),"RPC refused/invalid")
   result=j["result"];stamps.append({"op":op,"started_ns":started,"finished_ns":time.perf_counter_ns()})
   return result
  except BaseException:
   if p and p.poll() is None:
    p.terminate()
    try:p.wait(timeout=2)
    except subprocess.TimeoutExpired:p.kill();p.wait(timeout=2)
   # No retry. Shared stop file is asserted by parent on error.
   raise
 def find(selector):
  y=rpc("read","find_element",{**target,"selector":selector})
  w=y.get("window",{})
  need(y.get("status")=="unique" and y.get("match_count")==1 and y.get("complete") is True and y.get("truncated") is False and y.get("timed_out") is False,"incomplete/ambiguous selector")
  need(w.get("hwnd")==t["hwnd"] and w.get("pid")==t["pid"] and w.get("title")==TITLE,"returned target mismatch")
  e=y.get("element",{});need(all(e.get(k)==v for k,v in selector.items()),"returned control mismatch")
  return y
 find(EDIT);find(BUTTON)
 y=rpc("input","uia_set_value",{"target":target,"selector":EDIT,"value":marker})
 need(y.get("mutated") is True and y.get("denied") is False,"set not verified; no replay")
 need(not y.get("foreground_changed",True),"foreground changed on set")
 v=rpc("read","verify_control_value",{**target,"selector":EDIT,"expected_value":marker})
 need(v.get("exact_match") is True and not v.get("truncated",True) and v.get("actual_sha256")==hashlib.sha256(marker.encode()).hexdigest(),"fresh value readback failed")
 need(verify_marker(marker) is True,"independent fixture marker not verified")
 find(BUTTON)
 y=rpc("input","uia_invoke",{"target":target,"selector":BUTTON})
 need(y.get("invoked") is True and y.get("denied") is False,"invoke not confirmed; no retry")
 need(not y.get("foreground_changed",True),"foreground changed on invoke")
 check()
 if verify_action is not None:need(verify_action(marker) is True,"independent action oracle failed")
 return {"status":"completed_rpc_sequence","timings":stamps,"responses":raw,"fixture_authoritative":True}
def tests():
 t={"role":"target","pid":1,"hwnd":2,"title":TITLE,"class_name":CLASS}
 need(valid_target(t),"valid target rejected")
 need(not valid_target({**t,"role":"decoy"}),"decoy accepted")
 need(request("read","find_element",{})["op"]=="find_element","read shape")
 for kind,op in [("input","mouse_click"),("input","key_press"),("input","focus_window"),("input","guarded_batch"),("read","list_windows")]:
  try:request(kind,op,{})
  except RuntimeError:pass
  else:raise AssertionError("unexpected admitted op")
 print("8 pure guard assertions PASS. No plugin or GUI launched.")
if __name__=="__main__": tests()
