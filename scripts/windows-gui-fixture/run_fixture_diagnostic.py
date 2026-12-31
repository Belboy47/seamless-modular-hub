"""Single local fixture diagnostic; default is source-only validation."""
import argparse,hashlib,json,pathlib,secrets,sys,time
import local_slot as slotmod
import oracle,arm_adapter as arm
HERE=pathlib.Path(__file__).resolve().parent
ROOT=HERE.parents[1]
PROFILES=("staging-opt","debug","release")
def need(c,m):
    if not c:raise RuntimeError(m)
def save(p,x):p.write_text(json.dumps(x,indent=2),encoding="utf-8")
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def verify_sources():
    # Pin exact reused fixture and independent observer/oracle; no user hash input.
    for name,h in {"instrumented_fixture.py":"e65a5be0f3ce73f0ff394ada731075386a764feda58eab28894b11b9008255ab","observer.py":"8f7377104cb01b94afebf4aa5d4f4496f0b63207fab898b8a390e6e527694de1","oracle.py":"bafb8705c41cb749d9bfe11dbf7d56d4f7b3fc1e84b4bc8f54ae8a3babe57a43"}.items():
        need(hashlib.sha256((HERE/name).read_bytes().replace(b"\r\n",b"\n")).hexdigest()==h,"source pin mismatch "+name)
def configure_binaries(profile,*,root=ROOT):
    need(profile in PROFILES,"invalid profile")
    root=pathlib.Path(root).resolve()
    # Native is permitted only from the integrated checkout's prescribed folder.
    need(all((root/p).is_file() for p in ("Cargo.toml","plugins/windows-gui-input/Cargo.toml","plugins/windows-gui-read/Cargo.toml")),"SMH workspace manifests missing")
    target=root/"target";directory=target/profile
    need(target.resolve()==target and directory.resolve()==directory,"redirected build directory refused")
    pins={}
    for kind in ("read","input"):
        p=directory/("smh-plugin-windows-gui-"+kind+".exe")
        need(p.is_file() and p.resolve()==p,"local profile executable missing or redirected: "+str(p))
        # Snapshot actual local-built binary hashes as evidence, not a manual pin ritual.
        pins[kind]=(p,sha(p))
    arm.EXES=pins
    return {kind:{"path":str(p),"sha256":h} for kind,(p,h) in pins.items()}
def evidence_base():
    p=ROOT/"target"/"windows-gui-fixture-evidence"
    need(p.parent.resolve()==p.parent and p.resolve()==p,"redirected evidence directory refused")
    p.mkdir(exist_ok=True)
    return p
def verify_action(s,m):
    digest=hashlib.sha256(m.encode()).hexdigest()
    end=time.monotonic()+1.5
    while time.monotonic()<end:
        s.guard()
        rows=s.children["target"].snapshot()
        matches=[r for r in rows if r.get("event")=="action_recorded" and r.get("mono_ns",0)>=s.trial[3]]
        if len(matches)>1:raise slotmod.SafetyStop("duplicate action")
        if len(matches)==1:
            r=matches[0]
            return r.get("action_count")==1 and r.get("text_sha256")==digest and r.get("text_utf8_bytes")==31 and r.get("composer_cleared") is True
        time.sleep(.02)
    return False
def guard(s):
    s.guard()
    return True
def run(profile):
    # Prevent unattended remote launch (local interactive console is required).
    need(sys.platform=="win32" and sys.stdin.isatty() and sys.stdout.isatty(),"run locally from interactive Windows console only")
    need(HERE==ROOT/"scripts"/"windows-gui-fixture","run only from integrated repo scripts/windows-gui-fixture")
    verify_sources()
    pins=configure_binaries(profile)
    marker="SMH-DEV-"+secrets.token_hex(11)+"X";need(len(marker)==31,"marker length")
    s=slotmod.OwnedSlot(native_authorized=True,seconds=100,run_base=evidence_base())
    print("Disposable fixture only; one trial, no retries, no live staging.",flush=True)
    print("Evidence: "+str(s.run_dir),flush=True)
    result={"status":"not_started","profile":profile,"binary_hashes":pins,"marker_sha256":hashlib.sha256(marker.encode()).hexdigest()}
    evidence=None
    try:
        with s:
            s.wait_local_ready()
            s.begin_trial(count_limit=1,marker=marker,allow_set=True)
            result["status"]="begun"
            result["backend"]=arm.run_trial(s.target,marker,s.stop,time.time()+max(1,int(s.deadline-time.monotonic())),s.run_dir,guard=lambda:guard(s),verify_marker=s.verify_marker,consent=True,verify_action=lambda m:verify_action(s,m))
            evidence=s.end_trial()
            s.guard()
            result["status"]="rpc_sequence_completed"
    except BaseException as e:
        result.update(status="stopped_no_retry",error=type(e).__name__+": "+str(e))
    # Independent oracle only after observer has closed and written final bracket.
    if evidence is not None and result["status"]=="rpc_sequence_completed":
        try:
            rows={role:c.snapshot() for role,c in s.children.items()}
            scored=oracle.evaluate(**rows,marker=marker,expect_delivery=True,initial_count=0,decoy_id=s.ids["decoy"],target_id=s.ids["target"],start_ns=evidence["start_ns"],end_ns=evidence["end_ns"])
            # Include the post-trial interval until the observer has shut down;
            # fixture processes are stopped only after observer finalization.
            d=s.ids["decoy"]
            for r in rows["observer"]:
                if r.get("mono_ns",0)>=evidence["end_ns"]:
                    if r.get("event") in ("foreground","foreground_sample","observer_end"):
                        need((r.get("hwnd"),r.get("pid"))==(d["hwnd"],d["pid"]),"post-trial foreground drift")
                    need(not(r.get("event")=="focus" and r.get("role")=="target"),"post-trial target focus")
            for role in ("target","decoy"):
                for r in rows[role]:
                    if r.get("mono_ns",0)>=evidence["end_ns"] and r.get("event") in ("edit_changed","action_recorded","oracle_error"):
                        raise RuntimeError("post-trial unexpected mutation")
            result["oracle"]=scored
            cl=json.loads((s.run_dir/"cleanup.json").read_text(encoding="utf-8"))
            need(all(cl["owned_process_exited"].values()) and len(cl["owned_process_exited"])==3 and cl["violation"] is None,"cleanup/guard incomplete")
            result["status"]="delivery_verified" if scored["outcome"]=="delivery_verified" else "fail_or_unknown"
        except BaseException as e:
            result.update(status="fail_or_unknown",error=type(e).__name__+": "+str(e))
    if s.run_dir.exists():save(s.run_dir/"result.json",result)
    print(json.dumps({"status":result["status"],"error":result.get("error"),"evidence":str(s.run_dir)},indent=2),flush=True)
    return 0 if result["status"]=="delivery_verified" else 1
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--run-local-fixture",action="store_true")
    p.add_argument("--profile",choices=PROFILES,default="staging-opt")
    a=p.parse_args()
    if not a.run_local_fixture:
        verify_sources()
        arm.tests()
        print("DRY ONLY; source checks passed. No GUI, executable or desktop operations.")
        return 0
    return run(a.profile)
if __name__=="__main__":raise SystemExit(main())
