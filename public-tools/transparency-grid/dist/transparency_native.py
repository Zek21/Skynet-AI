"""Standalone Windows VS Code floating editor grid; never moves unrelated apps."""
import argparse, ctypes as C, ctypes.wintypes as W, hashlib, json, math, os
from pathlib import Path
import subprocess, time, uuid
U=C.WinDLL("user32", use_last_error=True)
D=C.WinDLL("dwmapi")
K=C.WinDLL("kernel32",use_last_error=True)
K.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD]
K.OpenProcess.restype=W.HANDLE
K.QueryFullProcessImageNameW.argtypes=[W.HANDLE,W.DWORD,W.LPWSTR,C.POINTER(W.DWORD)]
K.QueryFullProcessImageNameW.restype=W.BOOL
K.CloseHandle.argtypes=[W.HANDLE]
K.CloseHandle.restype=W.BOOL
U.SetProcessDpiAwarenessContext(C.c_void_p(-4))
T=C.WINFUNCTYPE(W.BOOL,W.HWND,W.LPARAM)
M=C.WINFUNCTYPE(W.BOOL,W.HANDLE,W.HDC,C.POINTER(W.RECT),W.LPARAM)
U.EnumWindows.argtypes=[T,W.LPARAM]
U.EnumDisplayMonitors.argtypes=[W.HDC,C.POINTER(W.RECT),M,W.LPARAM]
U.GetWindowTextW.argtypes=[W.HWND,W.LPWSTR,C.c_int]
U.IsWindowVisible.argtypes=[W.HWND]
U.GetWindowRect.argtypes=[W.HWND,C.POINTER(W.RECT)]
U.IsZoomed.argtypes=[W.HWND]
U.ShowWindowAsync.argtypes=[W.HWND,C.c_int]
U.SetWindowPos.argtypes=[W.HWND,W.HWND,C.c_int,C.c_int,C.c_int,C.c_int,W.UINT]
U.PostMessageW.argtypes=[W.HWND,W.UINT,W.WPARAM,W.LPARAM]
D.DwmGetWindowAttribute.argtypes=[W.HWND,W.DWORD,C.c_void_p,W.DWORD]

class Info(C.Structure):
    _fields_=[("size",W.DWORD),("monitor",W.RECT),("work",W.RECT),("flags",W.DWORD)]

def as_rect(r): return (r.left,r.top,r.right,r.bottom)

def monitors():
    found=[]
    @M
    def visit(handle,dc,rect,data):
        info=Info(); info.size=C.sizeof(info)
        ok=U.GetMonitorInfoW(C.c_void_p(handle),C.byref(info))
        if ok and info.work.right>info.work.left and info.work.bottom>info.work.top:
            found.append((as_rect(info.monitor),as_rect(info.work)))
        return True
    U.EnumDisplayMonitors(None,None,visit,0)
    return [work for _,work in sorted(found,key=lambda item:(item[0][0],item[0][1]))]

def is_code_process(process_id):
    # Floating windows can have only the document basename as their caption.
    # Authenticate the real executable, not a title or an internal test prefix.
    h=K.OpenProcess(0x1000,False,int(process_id))
    if not h:return False
    try:
        value=C.create_unicode_buffer(32768); size=W.DWORD(len(value))
        if not K.QueryFullProcessImageNameW(h,0,value,C.byref(size)):
            return False
        return Path(value.value).name.casefold() in {"code.exe","code - insiders.exe","code - oss.exe"}
    finally:
        K.CloseHandle(h)

def windows(hidden=False):
    found={}; process_cache={}
    @T
    def visit(h,_):
        if hidden or U.IsWindowVisible(h):
            value=C.create_unicode_buffer(2048); U.GetWindowTextW(h,value,len(value))
            if value.value:
                p=pid(h)
                if p not in process_cache:process_cache[p]=is_code_process(p)
                if process_cache[p]:found[int(h)]=value.value
        return True
    U.EnumWindows(visit,0)
    return found

def box(h,native=False):
    r=W.RECT()
    if native or D.DwmGetWindowAttribute(h,9,C.byref(r),C.sizeof(r))!=0:
        if not U.GetWindowRect(h,C.byref(r)): raise OSError("Missing editor window")
    return as_rect(r)

# Standalone edition never manages an ambient workbench, even if a similarly
# named Windows process or environment variable exists.
WORKBENCH = None
def managed_host():
    return None


def layout_values(layout):
    if layout is None:
        layout = {}
    if not isinstance(layout, dict):
        raise ValueError("Expected a layout settings object")
    limit = layout.get("maxTilesPerMonitor", 4)
    side = layout.get("startSide", "left")
    if type(limit) is not int or not 1 <= limit <= 4 or side not in ("left", "right"):
        raise ValueError("Grid requires 1 to 4 tiles and a left or right start")
    return limit, side


def configured_areas(areas, side):
    # Preserve physical numbering even when order is reversed.
    numbered = list(enumerate(areas, 1))
    return numbered[::-1] if side == "right" else numbered


def cells_for(area, count, side):
    x,y,r,b=area
    if count == 1:
        return [area]
    mx,my=(x+r)//2,(y+b)//2
    if count == 2:
        row=[(x,y,mx,b),(mx,y,r,b)]
        return row[::-1] if side == "right" else row
    top=[(x,y,mx,my),(mx,y,r,my)]
    bottom=[(x,my,mx,b),(mx,my,r,b)]
    return top[::-1]+bottom[::-1] if side == "right" else top+bottom


def pages(files,areas,host=None,layout=None):
    if not areas or len({p.name.casefold() for p in files})!=len(files):
        raise ValueError("Provide available monitors and unique editor filenames")
    limit,side=layout_values(layout)
    ordered=configured_areas(areas,side)
    # In single-tile mode the workbench remains untouched behind the floating view.
    host=host if limit>1 else None
    cap=limit*len(ordered)-(1 if host else 0)
    result=[]
    for start in range(0,max(len(files),1 if host else 0),cap):
        group=([Path(host['file'])] if host else [])+files[start:start+cap]
        placed=[]
        for i,(number,area) in enumerate(ordered):
            subset=group[i*limit:i*limit+limit]
            n=len(subset)
            if not n:
                continue
            cells=cells_for(area,n,side)
            placed.extend({"file":str(p),"rect":cell,"monitor":number,"maximize":n==1}
                          for p,cell in zip(subset,cells))
        if host:
            workbench={**placed.pop(0),**host}
            for row in placed:
                row["workbench"]=workbench.copy()
        result.append(placed)
    return result


def matches(title,p):
    prefix="[Extension Development Host] "
    caption=(title[len(prefix):] if title.startswith(prefix) else title).casefold()
    name=p.name.casefold()
    return caption==name or caption.startswith(name+" - ") or caption.startswith(name+" (preview) - ")

def distance(a,b):
    return max(abs(x-y) for x,y in zip(a,b))

def visible_box(h):
    # GetWindowRect includes invisible resize borders; use the DWM visible frame.
    r=W.RECT()
    if D.DwmGetWindowAttribute(h,9,C.byref(r),C.sizeof(r))!=0:
        raise OSError("Visible DWM frame unavailable")
    return as_rect(r)

def grid_seams(rows):
    # Compare only shared edges in the plan. An intentional empty quadrant
    # with three windows is not an unintended gap.
    seams=[]
    for i,a in enumerate(rows):
        for b in rows[i+1:]:
            if a["monitor"]!=b["monitor"]:
                continue
            for first,second in ((a,b),(b,a)):
                f,s=first["rect"],second["rect"]
                u,v=first["actual"],second["actual"]
                if f[2]==s[0] and min(f[3],s[3])>max(f[1],s[1]):
                    seams.append({"monitor":a["monitor"],"axis":"x","edge":f[2],"gap_px":v[0]-u[2]})
                if f[3]==s[1] and min(f[2],s[2])>max(f[0],s[0]):
                    seams.append({"monitor":a["monitor"],"axis":"y","edge":f[3],"gap_px":v[1]-u[3]})
    return seams

def arrange(page,owned):
    chosen={Path(row["file"]) for row in page}
    for p,h in owned.items():
        if p not in chosen:
            U.ShowWindowAsync(h,6)  # minimize only explicitly owned test/page windows
    for row in page:
        p=Path(row["file"]); h=owned[p]
        if not matches(windows(True).get(h,""),p): raise RuntimeError("Window title changed")
        U.ShowWindowAsync(h,9)
        target=row["rect"]
        x,y,r,b=target
        for i in range(5):
            time.sleep(.055)
            if row["maximize"] and U.IsZoomed(h) and distance(visible_box(h),target)==0: break
            logical=box(h,True); visible=box(h)
            offsets=[a-b for a,b in zip(logical,visible)]
            L,T,R,B=[a+b for a,b in zip(target,offsets)]
            if not U.SetWindowPos(h,None,L,T,R-L,B-T,0x54):
                raise C.WinError(C.get_last_error())
            if row["maximize"]:
                time.sleep(.13); U.ShowWindowAsync(h,3)
            else:
                time.sleep(.08)
                if distance(visible_box(h),target)==0: break
        row["handle"]=h
    U.WindowFromPoint.argtypes=[W.POINT]
    U.WindowFromPoint.restype=W.HWND
    U.GetAncestor.argtypes=[W.HWND,W.UINT]
    U.GetAncestor.restype=W.HWND
    for row in page:
        U.SetWindowPos(row["handle"],None,0,0,0,0,0x253)
    def samples(rect):
        x,y,r,b=rect
        return [U.GetAncestor(U.WindowFromPoint(W.POINT(x+round((r-x)*fx),y+round((b-y)*fy))),2)
                for fx,fy in ((.25,.25),(.5,.5),(.75,.70))]
    time.sleep(.55)
    # Occlusion is a measurement only. Do not lower, hide, or rearrange any
    # foreign application (including an unrelated app with a similar title).
    for row in page:
        h=row["handle"]; rect=visible_box(h); zoomed=bool(U.IsZoomed(h))
        exposed=samples(rect).count(h)
        row.update(actual=rect,title=windows(True).get(h,""),maximized=zoomed,desktopVisibleSamples=exposed,occluded=exposed<2,
                   ok=distance(rect,row["rect"])==0 and U.IsWindowVisible(h) and not U.IsIconic(h)
                   and zoomed==row["maximize"] and matches(windows(True).get(h,""),Path(row["file"])))
    return all(r["ok"] for r in page) and all(x["gap_px"]==0 for x in grid_seams(page))

U.IsIconic.argtypes=[W.HWND]
U.GetWindowThreadProcessId.argtypes=[W.HWND,C.POINTER(W.DWORD)]
def pid(h):
    p=W.DWORD(); U.GetWindowThreadProcessId(h,C.byref(p)); return p.value

def safe_window_state(h):
    iconic=bool(U.IsIconic(h)); zoomed=bool(U.IsZoomed(h)); rect=None
    if not iconic:
        try: rect=list(visible_box(h))
        except OSError:
            try: rect=list(box(h,True))
            except OSError: rect=None
    return {"rect":rect,"maximized":zoomed,"minimized":iconic}

def clamp_rect_to_monitors(target, areas):
    if not areas:
        return list(target), False
    tx, ty, tr, tb = target
    w = max(200, tr - tx); h = max(150, tb - ty)
    best = None; best_overlap = -1
    for ax, ay, ar, ab in areas:
        ox = max(0, min(tr, ar) - max(tx, ax))
        oy = max(0, min(tb, ab) - max(ty, ay))
        area = ox * oy
        if area > best_overlap:
            best_overlap = area; best = (ax, ay, ar, ab)
    ax, ay, ar, ab = best
    if best_overlap > 0 and tx >= ax and ty >= ay and tr <= ar and tb <= ab:
        return [tx, ty, tr, tb], False
    cw = min(w, ar - ax); ch = min(h, ab - ay)
    nx = min(max(tx, ax), ar - cw)
    ny = min(max(ty, ay), ab - ch)
    return [nx, ny, nx + cw, ny + ch], True

def restore_owned(entries):
    if not isinstance(entries,list): raise ValueError("Expected list of owned window restore entries")
    live_areas=monitors(); restored=[]; skipped=[]
    for r in entries:
        h=int(r["hwnd"]); f=Path(r["file"]); expected_pid=int(r["pid"])
        if not matches(windows(True).get(h,""),f) or pid(h)!=expected_pid:
            skipped.append({"file":str(f),"hwnd":h,"reason":"identity_mismatch"}); continue
        def record_failure(reason, **details):
            skipped.append({"file":str(f),"hwnd":h,"reason":reason,**details})
        if r.get("minimized"):
            U.ShowWindowAsync(h,6)
            for _ in range(5):
                if U.IsIconic(h): break
                time.sleep(.06)
            if U.IsIconic(h):
                restored.append({"file":str(f),"hwnd":h,"minimized":True})
            else:
                record_failure("minimize_not_verified")
            continue
        target=r.get("rect"); clamped=False
        if not isinstance(target,list) or len(target)!=4:
            record_failure("missing_restore_geometry"); continue
        if not live_areas:
            record_failure("no_live_monitors"); continue
        clamped_target, clamped=clamp_rect_to_monitors(target,live_areas)
        U.ShowWindowAsync(h,9)
        move_error=None
        for _ in range(4):
            time.sleep(.05)
            logical=box(h,True); visible=box(h)
            offsets=[a-b for a,b in zip(logical,visible)]
            L,T,R,B=[a+b for a,b in zip(clamped_target,offsets)]
            if not U.SetWindowPos(h,None,L,T,R-L,B-T,0x54):
                move_error="set_window_position_failed"; break
            time.sleep(.06)
            if distance(visible_box(h),tuple(clamped_target))==0: break
        if move_error:
            record_failure(move_error);continue
        expected_zoom=bool(r.get("maximized"))
        if expected_zoom:
            U.ShowWindowAsync(h,3)
            for _ in range(5):
                time.sleep(.06)
                if U.IsZoomed(h) and not U.IsIconic(h):break
        measured=list(visible_box(h))
        zoom=bool(U.IsZoomed(h)); minimized=bool(U.IsIconic(h))
        # A maximized window can be rehomed after a monitor was disconnected.
        # Normal rectangles must be exact; maximized rectangles must equal one
        # current work area and the actual maximized flag must match.
        geometry_ok=(any(distance(measured,area)<=1 for area in live_areas)
                     if expected_zoom else distance(measured,clamped_target)==0)
        if minimized or zoom!=expected_zoom or not geometry_ok:
            record_failure("restore_geometry_or_state_not_verified",rect=measured,
                           target=clamped_target,maximized=zoom,minimized=minimized)
            continue
        restored.append({"file":str(f),"hwnd":h,"rect":measured,"clamped":clamped,
                         "maximized":zoom,"minimized":minimized})
    return {"ok":len(skipped)==0,"restored":restored,"skipped":skipped}

def main():
    import sys
    req=json.load(sys.stdin)
    op=req["op"]
    if op=="snapshot":
        areas=monitors()
        return {"areas":areas,
                "monitors":[{"number":i+1,"work":list(a),"width":a[2]-a[0],"height":a[3]-a[1]} for i,a in enumerate(areas)],
                "windows":[{"hwnd":h,"pid":pid(h),"title":t,
                "visible":bool(U.IsWindowVisible(h) and not U.IsIconic(h)),**safe_window_state(h)}
                for h,t in windows(True).items()]}
    if op=="plan":
        host=None if req.get("ignoreHost") else managed_host()
        return pages([Path(x) for x in req["files"]],monitors(),host,req.get("layout"))
    if op=="restore":
        return restore_owned(req.get("entries",[]))
    if op=="idle":
        host=managed_host()
        # Do not cover unrelated editors or a Transparency grid still in progress.
        if not host or any(h!=host["hwnd"] for h in windows()):
            return {"ok":False,"reason":"No exclusive managed VS Code workbench"}
        _,side=layout_values(req.get("layout"))
        areas=configured_areas(monitors(),side)
        if not areas:
            return {"ok":False,"reason":"No monitor available"}
        number,area=areas[0]
        row={**host,"rect":area,"monitor":number,"maximize":True}
        return {"ok":arrange([row],{WORKBENCH:host["hwnd"]}),"workbench":row}
    if op=="place":
        rows=req["rows"]; owned={Path(r["file"]):r["hwnd"] for r in req["owned"]}
        titles=windows(True)
        for r in req["owned"]:
            h=r["hwnd"]
            if not matches(titles.get(h,""),Path(r["file"])) or pid(h)!=r["pid"]:
                raise RuntimeError("Floating editor identity changed")
        host=next((r.pop("workbench",None) for r in rows if r.get("workbench")),None)
        for r in rows:
            r.pop("workbench",None)
        combined=rows
        if host:
            live=managed_host()
            if not live or any(live[k]!=host[k] for k in ("file","pid","hwnd")):
                raise RuntimeError("Managed workbench identity changed")
            owned[WORKBENCH]=host["hwnd"]
            combined=[host]+rows
        ok=arrange(combined,owned)
        seams=grid_seams(combined)
        if host is not None:
            host["zero_gap_proof"]={"bounds":"DWM visible frame, physical pixels","seams":seams,"edges_verified":ok}
        return {"ok":ok,"tiles":rows,"workbench":host,"seams":seams,"off_page_minimized":all(
            U.IsIconic(h) or not U.IsWindowVisible(h) for h in set(owned.values())-{r["handle"] for r in combined})}
    raise ValueError("Unknown native editor operation")

if __name__=="__main__": print(json.dumps(main()))
