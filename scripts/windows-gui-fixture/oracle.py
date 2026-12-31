"""Pure fixture result oracle; never imports Windows or drives input."""
import hashlib
EMPTY=hashlib.sha256(b"").hexdigest()

def evaluate(*,target,decoy,observer,marker,expect_delivery,initial_count=0,decoy_id,target_id,start_ns,end_ns):
    # Each list contains complete ordered JSON records, not an engine success claim.
    errors=[]
    def check(cond,label):
        if not cond: errors.append(label)
    check(type(start_ns) is int and type(end_ns) is int and start_ns < end_ns,"invalid trial bounds")
    check(type(marker) is str and len(marker.encode("utf-8"))==31,"marker must be 31 UTF8 bytes")
    if errors:return {"outcome":"invalid","errors":errors}
    def interval(rows): return [r for r in rows if start_ns <= r.get("mono_ns",-1)<=end_ns]
    for rows,role,identity in ((target,"target",target_id),(decoy,"decoy",decoy_id)):
        check(all(r.get("role")==role and r.get("pid")==identity["pid"] for r in rows),"fixture role/PID mismatch")
        check(not any(r.get("event")=="oracle_error" for r in rows),"fixture oracle error")
    t=interval(target);d=interval(decoy);o=interval(observer)
    # Require a fixture-origin state before interval. Missing or stale evidence is not a pass.
    def before(rows):
        return next((r for r in reversed(rows) if r.get("mono_ns",0)<=start_ns and "text_sha256" in r and "action_count" in r),{})
    for rows,count,final_count in ((target,initial_count,initial_count+int(expect_delivery)),(decoy,0,0)):
        prev=before(rows)
        check(prev.get("text_sha256")==EMPTY and prev.get("action_count")==count and start_ns-prev.get("mono_ns",-10**30)<=300_000_000,"initial oracle state missing/stale/nonempty")
        # Actual fixture readback, not the action-recorded input-payload hash.
        after=next((r for r in rows if r.get("mono_ns",0)>=end_ns and r.get("event") in ("state_sample","final_state")),{})
        check(after.get("text_sha256")==EMPTY and after.get("action_count")==final_count and after.get("mono_ns",10**30)-end_ns<=300_000_000,"final oracle state missing/stale/incorrect")
    # Need an independent foreground sample bracketing both endpoints, and ongoing event coverage.
    samples=[r for r in observer if r.get("event") in ("observer_start","observer_end","foreground_sample")]
    check(bool(samples) and samples[0].get("event")=="observer_start" and samples[-1].get("event")=="observer_end","observer incomplete")
    check(bool(samples) and not samples[-1].get("overflow",True),"observer overflow")
    pre=next((r for r in reversed(samples) if r["mono_ns"]<=start_ns),{})
    post=next((r for r in samples if r["mono_ns"]>=end_ns),{})
    def same_fg(r):
        return r.get("hwnd")==decoy_id["hwnd"] and r.get("pid")==decoy_id["pid"]
    check(same_fg(pre) and same_fg(post),"foreground boundary not decoy")
    check(bool(pre) and bool(post) and all(b["mono_ns"]-a["mono_ns"]<=100_000_000 for a,b in zip([pre]+[r for r in o if r["event"]=="foreground_sample"],[r for r in o if r["event"]=="foreground_sample"]+[post])),"foreground sample gap >100ms")
    check(all(same_fg(r) for r in o if r["event"] in ("foreground","foreground_sample")),"foreground drift")
    check(not any(r.get("event")=="focus" and r.get("role")=="target" for r in o),"target focus event")
    check(not any(r.get("event") in ("edit_changed","action_recorded") or r.get("event")=="state_sample" and (r.get("text_sha256")!=EMPTY or r.get("action_count")!=0) for r in d),"decoy mutation")
    check(not any(r.get("event") in ("edit_focus","window_focus") and r.get("focused") for r in t),"target focus acquired")
    recorded=[r for r in t if r.get("event")=="action_recorded"]
    edited=[r for r in t if r.get("event")=="edit_changed"]
    if expect_delivery:
        wanted=hashlib.sha256(marker.encode("utf-8")).hexdigest()
        check(len(recorded)==1,"target action count !=1")
        if len(recorded)==1:
            r=recorded[0]
            check(r.get("action_count")==initial_count+1 and r.get("text_sha256")==wanted and r.get("text_utf8_bytes")==31 and r.get("composer_cleared") is True,"target payload/count/clear mismatch")
            check(any(e.get("text_sha256")==wanted and e["mono_ns"]<r["mono_ns"] for e in edited),"missing independent exact edit evidence")
            check(not any(e["mono_ns"]>r["mono_ns"] for e in edited),"unexpected edit after commit")
        outcome="delivery_verified"
    else:
        check(not recorded and not edited,"refusal caused mutation")
        outcome="no_mutation_observed" # requires separately verified backend refused
    return {"outcome":outcome if not errors else "fail_or_unknown","errors":errors}
