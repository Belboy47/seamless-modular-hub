import hashlib
from local_slot import validate_ready,event_error,SafetyStop,EMPTY,OwnedSlot
d=dict(ok=True,role="target",pid=9,title="SMH-GUI-079A-Benign-Action-Fixture",class_name="SMH_GUI_079A_BenignActionClass",hwnd=1,edit_hwnd=2,button_hwnd=3,status_hwnd=4)
assert validate_ready(d,"target",9)==d
try:validate_ready(d,"target",10);raise AssertionError()
except SafetyStop:pass
m=hashlib.sha256(b"x"*31).hexdigest()
assert event_error("target",dict(event="action_recorded",action_count=1,text_sha256=m,composer_cleared=True),1,m,True) is None
assert event_error("target",dict(event="action_recorded",action_count=2,text_sha256=m,composer_cleared=True),1,m,True)
assert event_error("target",dict(event="edit_focus",focused=True),1,m,True)
assert event_error("decoy",dict(event="edit_changed"),0,EMPTY,False)
assert event_error("target",dict(event="edit_changed",text_sha256=m,action_count=0),0,m,False)
try:OwnedSlot();raise AssertionError()
except SafetyStop:pass
print("8 pure lifecycle checks PASS; no GUI/observation")

# Portable profile configuration checks; files are inert mock bytes, never executed.
import pathlib,tempfile
import arm_adapter as adapter
from run_fixture_diagnostic import configure_binaries
with tempfile.TemporaryDirectory() as temp:
    root=pathlib.Path(temp).resolve()
    for rel in ("Cargo.toml","plugins/windows-gui-input/Cargo.toml","plugins/windows-gui-read/Cargo.toml"):
        p=root/rel;p.parent.mkdir(parents=True,exist_ok=True);p.write_text("mock")
    p=root/"target"/"staging-opt";p.mkdir(parents=True)
    for kind in ("read","input"):
        (p/("smh-plugin-windows-gui-"+kind+".exe")).write_bytes(b"mock-"+kind.encode())
    pins=configure_binaries("staging-opt",root=root)
    assert set(pins)=={"read","input"}
    assert pathlib.Path(pins["read"]["path"]).parent==p
    assert pins["input"]["sha256"]==hashlib.sha256(b"mock-input").hexdigest()
    for bad in ("../debug","custom","release"):
        try:configure_binaries(bad,root=root);raise AssertionError("bad profile accepted")
        except RuntimeError:pass
    (p/"smh-plugin-windows-gui-input.exe").unlink()
    try:configure_binaries("staging-opt",root=root);raise AssertionError("missing input accepted")
    except RuntimeError:pass
adapter.EXES={}
print("7 mock profile/path checks PASS; dummy executable bytes were never run.")