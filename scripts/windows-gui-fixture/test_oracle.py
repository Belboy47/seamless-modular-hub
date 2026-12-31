import copy, hashlib, json
from observer import validate_identity
from oracle import evaluate, EMPTY
def entry(role,pid,hwnd):
    return dict(role=role,pid=pid,hwnd=hwnd,edit_hwnd=hwnd+1,button_hwnd=hwnd+2,status_hwnd=hwnd+3,title="SMH-GUI-079A-Benign-Action-Fixture",class_name="SMH_GUI_079A_BenignActionClass")
ids={"target":entry("target",10,100),"decoy":entry("decoy",20,200)}
assert validate_identity(ids)==ids
bad=copy.deepcopy(ids);bad["target"]["pid"]=20
try: validate_identity(bad);raise AssertionError("aliased pid")
except ValueError: pass
marker="x"*31;wanted=hashlib.sha256(marker.encode()).hexdigest()
def row(role,event,ns,**k):return dict(role=role,pid=ids[role]["pid"],event=event,mono_ns=ns,**k)
target=[row("target","initial_state",0,action_count=0,text_sha256=EMPTY),row("target","edit_changed",21,action_count=0,text_sha256=wanted),row("target","edit_changed",25,action_count=1,text_sha256=EMPTY),row("target","action_recorded",26,action_count=1,text_sha256=wanted,text_utf8_bytes=31,composer_cleared=True),row("target","state_sample",45,action_count=1,text_sha256=EMPTY)]
decoy=[row("decoy","initial_state",0,action_count=0,text_sha256=EMPTY),row("decoy","state_sample",45,action_count=0,text_sha256=EMPTY)]
observer=[dict(event="observer_start",mono_ns=1,hwnd=200,pid=20),dict(event="foreground_sample",mono_ns=22,hwnd=200,pid=20),dict(event="foreground_sample",mono_ns=39,hwnd=200,pid=20),dict(event="observer_end",mono_ns=50,hwnd=200,pid=20,overflow=False)]
def run(t=target,d=decoy,o=observer,expected=True):return evaluate(target=t,decoy=d,observer=o,marker=marker,expect_delivery=expected,decoy_id=ids["decoy"],target_id=ids["target"],start_ns=10,end_ns=40)["outcome"]
assert run()=="delivery_verified"
assert run(target+[row("target","action_recorded",27)])=="fail_or_unknown"
assert run(d=decoy+[row("decoy","edit_changed",28)])=="fail_or_unknown"
assert run(o=observer[:2]+[dict(event="foreground",mono_ns=23,hwnd=100,pid=10)]+observer[2:])=="fail_or_unknown"
assert run(o=observer[:-1])=="fail_or_unknown"
assert run(t=target[:1]+[row("target","state_sample",45,action_count=0,text_sha256=EMPTY)],expected=False)=="no_mutation_observed"
assert run(expected=False)=="fail_or_unknown"
assert run(t=target[:1])=="fail_or_unknown"
print("10 synthetic checks PASS; no GUI, no desktop observation")
