"use strict";
const fs = require('node:fs');
const path = require('node:path');
const cp = require('node:child_process');
const crypto = require('node:crypto');
const { promisify } = require('node:util');
const vscode = require('vscode');
const command = 'screenmemory.transparencyGrid';
const isMatch = (title,file) => {
    const caption = String(title || '').replace(/^\[Extension Development Host\] /,'').toLowerCase();
    const name = path.basename(file).toLowerCase();
    return caption===name || caption.startsWith(name+' - ') || caption.startsWith(name+' (preview) - ');
};
const samePath = (a,b) => !!a && !!b && path.resolve(a).toLowerCase()===path.resolve(b).toLowerCase();
const sleep = ms => new Promise(r=>setTimeout(r,ms));

function validateLayout(raw) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw Error('Layout must be an object');
    const { maxTilesPerMonitor, startSide } = raw;
    if (!Number.isInteger(maxTilesPerMonitor) || maxTilesPerMonitor < 1 || maxTilesPerMonitor > 4)
        throw Error('maxTilesPerMonitor must be an integer between 1 and 4');
    if (startSide !== 'left' && startSide !== 'right')
        throw Error('startSide must be "left" or "right"');
    return { maxTilesPerMonitor, startSide };
}
function readCommittedLayout() {
    const config = vscode.workspace.getConfiguration('screenmemory.transparencyGrid');
    return validateLayout({ maxTilesPerMonitor: config.get('maxTilesPerMonitor', 4), startSide: config.get('startSide', 'left') });
}
function native(input) {
    if (input.op === 'plan' || input.op === 'idle') {
        const layout = input.layout ? validateLayout(input.layout) : readCommittedLayout();
        input = { ...input, layout };
    }
    return new Promise((resolve,reject)=>{
        const configured = vscode.workspace.getConfiguration('screenmemory.transparencyGrid').get('pythonExecutable', 'py');
        const executable = String(configured || 'py').trim() || 'py';
        const args = /^py(?:[.]exe)?$/i.test(path.basename(executable)) ? ['-3'] : [];
        const child=cp.spawn(executable,[...args,path.join(__dirname,'transparency_native.py')],{windowsHide:true});
        const timer=setTimeout(()=>{child.kill();reject(Error('Native grid timeout'));},12000);
        let out='',err='';
        child.stdout.on('data',x=>out+=x);
        child.stderr.on('data',x=>err+=x);
        child.on('error', e=>{clearTimeout(timer);reject(Error('Could not start Python 3. Install Python or set Transparency Grid: Python Executable. '+e.message));});
        child.on('close', n=>{clearTimeout(timer);if(n) return reject(Error(err));try{resolve(JSON.parse(out))}catch(e){reject(e)}});
        child.stdin.end(JSON.stringify(input));
    });
}

async function waitFor(probe,seconds=6) {
    for(const end=Date.now()+seconds*1000;Date.now()<end;) {
        const x=await probe(); if(x) return x;
        await sleep(125);
    }
}

async function makeFloating(file,owned) {
    if(owned.has(file)) return;
    const before=await native({op:'snapshot'});
    if(before.windows.some(w=>isMatch(w.title,file))) throw Error('File already has a window: '+file);
    const existing=new Set(before.windows.map(w=>w.hwnd));
    const pids=new Set(before.windows.map(w=>w.pid));
    const originalTabs=new Set(vscode.window.tabGroups.all.flatMap(g=>g.tabs));
    const doc=await vscode.workspace.openTextDocument(vscode.Uri.file(file));
    if(doc.isDirty || [...originalTabs].some(t=>samePath(t.input?.uri?.fsPath,file)))
        throw Error('File already has an active editor: '+file);
    await vscode.window.showTextDocument(doc,{preview:false,preserveFocus:false,viewColumn:vscode.ViewColumn.One});
    const shown=await waitFor(async()=>{
        const matching=vscode.window.tabGroups.all.flatMap(g=>g.tabs)
            .filter(t=>samePath(t.input?.uri?.fsPath,file));
        return matching.length===1 && !matching[0].isDirty && matching[0].isActive ? matching[0] : undefined;
    },3);
    if(!shown) throw Error('Could not bind exact file tab: '+file);
    // Native two-window diagnostic: the URI-bearing command moves the
    // exact uniquely bound tab even while another auxiliary window retains
    // global activeTextEditor. Use explicit target, not global focus.
    await vscode.commands.executeCommand('workbench.action.moveEditorToNewWindow',doc.uri);
    const found=await waitFor(async()=>{
        const after=await native({op:'snapshot'});
        const hits=after.windows.filter(w=>!existing.has(w.hwnd) && pids.has(w.pid) && isMatch(w.title,file));
        const tabs=vscode.window.tabGroups.all.flatMap(g=>g.tabs).filter(t=>!originalTabs.has(t) && samePath(t.input?.uri?.fsPath,file));
        return hits.length===1 && tabs.length===1 ? {window:hits[0],tab:tabs[0]} : undefined;
    });
    if(!found) throw Error('VS Code did not expose a verified floating editor: '+file+'; '+JSON.stringify((await native({op:'snapshot'})).windows.filter(w=>isMatch(w.title,file))));
    owned.set(file,{...found.window,file,tab:found.tab});
}
async function render(files,page,owned,layoutOverride) {
    const plan=await native({op:'plan',files,...(layoutOverride?{layout:validateLayout(layoutOverride)}:{})});
    const rows=plan[page-1];
    if(!rows) throw Error('Page out of range');
    // First hide exits before bringing any new editor into a full page.
    if(owned.size) {
        const retained=rows.filter(r=>owned.has(r.file));
        await native({op:'place',rows:retained,owned:[...owned.values()].map(({tab,...data})=>data)});
    }
    for(const row of rows) await makeFloating(row.file,owned);
    return native({op:'place',rows,owned:[...owned.values()].map(({tab,...data})=>data)});
}

async function captureOwnedSnapshot(owned, nativeFn = native) {
    if (!owned.size) return [];
    const snap = await nativeFn({ op: 'snapshot' });
    const byHwnd = new Map(snap.windows.map(w => [w.hwnd, w]));
    const entries = [];
    for (const [file, entry] of owned) {
        const live = byHwnd.get(entry.hwnd);
        if (!live || live.pid !== entry.pid || !isMatch(live.title, file)) continue;
        entries.push({ file, hwnd: entry.hwnd, pid: entry.pid, rect: live.rect || null, maximized: Boolean(live.maximized), minimized: Boolean(live.minimized) });
    }
    return entries;
}
function ensureUndoStack(s) {
    if (s && !Array.isArray(s.undoStack)) s.undoStack = [];
    return s;
}
function createTransparencyGridRuntime(deps = {}) {
    const nativeFn = deps.native || native;
    const renderFn = deps.render || render;
    const closeEditorFn = deps.closeCurrentEditor || closeCurrentEditor;
    const readLayoutFn = deps.readCommittedLayout || readCommittedLayout;
    const captureFn = deps.captureOwnedSnapshot || (owned => captureOwnedSnapshot(owned, nativeFn));
    const showWarningFn = deps.showWarningMessage || (msg => vscode.window.showWarningMessage(msg));
    const commitLayout = deps.commitLayout || (async function commitLayout(layout) {
        const valid = validateLayout(layout);
        const config = vscode.workspace.getConfiguration('screenmemory.transparencyGrid');
        await config.update('maxTilesPerMonitor', valid.maxTilesPerMonitor, vscode.ConfigurationTarget.Global);
        await config.update('startSide', valid.startSide, vscode.ConfigurationTarget.Global);
        return valid;
    });
    let session = deps.initialSession, busy = false;
    async function exclusive(fn) {
        if (busy) throw Error('Transparency grid is already working');
        busy = true; try { return await fn(); } finally { busy = false; }
    }
    async function applyFromPanel({ files, page, layout }) {
        return exclusive(async () => {
            const validLayout = validateLayout(layout);
            if (!Array.isArray(files) || !files.length) throw Error('Select at least one file before applying');
            if (!Number.isInteger(page) || page < 1) throw Error('Page must be a positive integer');
            const cleanFiles = files.map(f => path.resolve(f));
            const preConfig = readLayoutFn();
            const hadSession = Boolean(session);
            if (session) ensureUndoStack(session);
            const prevFiles = session ? [...session.files] : [];
            const prevPage = session ? session.page : 1;
            const prevAppliedLayout = session ? (session.appliedLayout || preConfig) : preConfig;
            const prevOwnedKeys = session ? new Set(session.owned.keys()) : new Set();
            const prevEntries = (session && session.owned.size) ? await captureFn(session.owned) : [];
            const targetOwned = session ? session.owned : new Map();

            let prefWriteStarted = false;
            try {
                const result = await renderFn(cleanFiles, page, targetOwned, validLayout);
                if (!result || !result.ok || !result.off_page_minimized) {
                    throw Error('Floating grid did not match its measured layout');
                }
                prefWriteStarted = true;
                await commitLayout(validLayout);

                const addedFiles = [...targetOwned.keys()].filter(f => !prevOwnedKeys.has(f));
                if (!hadSession) {
                    session = {
                        files: cleanFiles,
                        owned: targetOwned,
                        page,
                        appliedLayout: validLayout,
                        undoStack: [{ kind: 'close-owned', page: 1, layout: preConfig, files: [], addedFiles }]
                    };
                } else {
                    ensureUndoStack(session);
                    session.undoStack.push({
                        kind: prevEntries.length ? 'restore-geometry' : 'close-owned',
                        page: prevPage,
                        layout: prevAppliedLayout,
                        files: prevFiles,
                        entries: prevEntries,
                        addedFiles
                    });
                    session.files = cleanFiles;
                    session.page = page;
                    session.appliedLayout = validLayout;
                }
                return { result, page: session.page, canUndo: session.undoStack.length > 0 };
            } catch (err) {
                const unclosedNew = [];
                for (const [file, entry] of [...targetOwned]) {
                    if (prevOwnedKeys.has(file)) continue;
                    try {
                        if (await closeEditorFn(file, entry)) targetOwned.delete(file);
                        else unclosedNew.push(file);
                    } catch {
                        unclosedNew.push(file);
                    }
                }
                if (prevEntries.length) {
                    try { await nativeFn({ op: 'restore', entries: prevEntries }); } catch {}
                }
                if (prefWriteStarted) {
                    try { await commitLayout(preConfig); } catch {}
                }
                if (!hadSession) {
                    if (targetOwned.size > 0) {
                        session = {
                            files: [...targetOwned.keys()],
                            owned: targetOwned,
                            page: 1,
                            appliedLayout: preConfig,
                            undoStack: [{ kind: 'close-owned', page: 1, layout: preConfig, files: [], partialRollback: true, unclosedNew }]
                        };
                    } else {
                        session = undefined;
                    }
                } else {
                    session.files = prevFiles;
                    session.page = prevPage;
                    session.appliedLayout = prevAppliedLayout;
                }
                throw err;
            }
        });
    }
    async function restorePreviousLayout() {
        return exclusive(async () => {
            if (!session) return { ok: false, reason: 'No owned layout snapshot to restore' };
            ensureUndoStack(session);
            if (!session.undoStack.length) return { ok: false, reason: 'No owned layout snapshot to restore' };
            const top = session.undoStack[session.undoStack.length - 1];
            if (top.kind === 'restore-geometry') {
                if (!top.geometryRestored) {
                    const unclosedAdded = [];
                    for (const file of (top.addedFiles || [])) {
                        const entry = session.owned.get(file);
                        if (!entry) continue;
                        if (await closeEditorFn(file, entry)) session.owned.delete(file);
                        else unclosedAdded.push(file);
                    }
                    top.addedFiles = unclosedAdded;
                    if (!top.entries || !top.entries.length) {
                        top.lastRestoreAttempt = { at: new Date().toISOString(), reason: 'empty_snapshot', unclosedAdded };
                        return { ok: false, partial: true, reason: 'No verifiable owned windows in undo snapshot', unclosedAdded, retainedUndo: true, canUndo: session.undoStack.length > 0 };
                    }
                    const res = await nativeFn({ op: 'restore', entries: top.entries });
                    const skipped = Array.isArray(res.skipped) ? res.skipped : [];
                    const restored = Array.isArray(res.restored) ? res.restored : [];
                    const complete = Boolean(res.ok) && skipped.length === 0 && unclosedAdded.length === 0;
                    if (!complete) {
                        top.lastRestoreAttempt = { at: new Date().toISOString(), restored, skipped, unclosedAdded };
                        return { ok: false, partial: true, restored: restored.length, skipped: skipped.length, skippedEntries: skipped, unclosedAdded, retainedUndo: true, canUndo: session.undoStack.length > 0 };
                    }
                    top.geometryRestored = true;
                    top.restoredCount = restored.length;
                    session.page = top.page;
                    if (top.files && top.files.length) session.files = [...top.files];
                }
                if (top.layout) {
                    try {
                        await commitLayout(top.layout);
                        session.appliedLayout = top.layout;
                    } catch (err) {
                        top.lastRestoreAttempt = { at: new Date().toISOString(), stage: 'commitLayout', error: String(err.message || err), restoredCount: top.restoredCount || 0, skipped: [], unclosedAdded: [] };
                        return { ok: false, partial: true, stage: 'commitLayout', error: String(err.message || err), restored: top.restoredCount || 0, skipped: 0, unclosedAdded: [], retainedUndo: true, canUndo: session.undoStack.length > 0 };
                    }
                }
                session.undoStack.pop();
                return { ok: true, restored: top.restoredCount || 0, skipped: 0, canUndo: session.undoStack.length > 0 };
            }
            for (const [file, entry] of [...session.owned]) {
                if (await closeEditorFn(file, entry)) session.owned.delete(file);
            }
            if (session.owned.size === 0) {
                if (top.layout) {
                    try {
                        await commitLayout(top.layout);
                    } catch (err) {
                        top.ownedClosed = true;
                        top.lastRestoreAttempt = { at: new Date().toISOString(), stage: 'commitLayout', error: String(err.message || err), remainingOwned: [] };
                        return { ok: false, partial: true, stage: 'commitLayout', error: String(err.message || err), closedAllOwned: true, remainingOwned: 0, retainedUndo: true, canUndo: session.undoStack.length > 0 };
                    }
                }
                session.undoStack.pop();
                session = undefined;
                await nativeFn({ op: 'idle' });
                return { ok: true, closedAllOwned: true, canUndo: false };
            }
            top.lastRestoreAttempt = { at: new Date().toISOString(), remainingOwned: [...session.owned.keys()] };
            showWarningFn('Transparency left unsaved or unverifiable editors open.');
            return { ok: false, partial: true, remainingOwned: session.owned.size, retainedUndo: true, canUndo: session.undoStack.length > 0 };
        });
    }
    return { exclusive, commitLayout, applyFromPanel, restorePreviousLayout, getSession: () => session, setSession: s => { session = s; } };
}
function registerTransparencyGrid(ctx) {
    const { openTransparencyGridPanel } = require('./transparencyGridPanel.cjs');
    const rt = createTransparencyGridRuntime();
    ctx.subscriptions.push(vscode.commands.registerCommand(command + 'Panel', () =>
        openTransparencyGridPanel(ctx, { native, readCommittedLayout, validateLayout, getSession: rt.getSession, applyFromPanel: rt.applyFromPanel, restorePreviousLayout: rt.restorePreviousLayout })
    ));
    ctx.subscriptions.push(vscode.commands.registerCommand(command + 'Restore', () => rt.restorePreviousLayout()));
    ctx.subscriptions.push(vscode.commands.registerCommand(command,()=>rt.exclusive(async()=>{
        const uris=await vscode.window.showOpenDialog({canSelectMany:true,canSelectFiles:true,openLabel:'Tile as floating editors'});
        if(!uris?.length) return;
        const cur = rt.getSession();
        if(cur?.owned.size) throw Error('Close the previous Transparency grid before opening another');
        const files=uris.map(u=>u.fsPath);
        const preLayout=readCommittedLayout();
        const nextSession={files,owned:new Map(),page:1,appliedLayout:preLayout,undoStack:[{kind:'close-owned',page:1,layout:preLayout,files:[]}]};
        rt.setSession(nextSession);
        const result=await render(files,1,nextSession.owned);
        if(!result.ok||!result.off_page_minimized) throw Error('Floating grid did not match its measured layout');
    })));
    ctx.subscriptions.push(vscode.commands.registerCommand(command+'Page',()=>rt.exclusive(async()=>{
        const cur = rt.getSession();
        if(!cur) return;
        const plan=await native({op:'plan',files:cur.files});
        const answer=await vscode.window.showQuickPick(plan.map((_,i)=>String(i+1)),{placeHolder:'Transparency grid page'});
        if(!answer) return;
        const result=await render(cur.files,Number(answer),cur.owned);
        if(!result.ok||!result.off_page_minimized) throw Error('Floating grid did not match its measured layout');
        cur.page=Number(answer);
    })));
    ctx.subscriptions.push(vscode.commands.registerCommand(command+'Close',()=>rt.exclusive(async()=>{
        const cur = rt.getSession();
        if(!cur) return;
        for(const [file,entry] of [...cur.owned]) {
            if(await closeCurrentEditor(file,entry)) cur.owned.delete(file);
        }
        if(cur.owned.size===0) {
            rt.setSession(undefined);
            await native({op:'idle'});
        } else vscode.window.showWarningMessage('Transparency left unsaved or unverifiable editors open.');
    })));
}

async function closeCurrentEditor(file,entry) {
    for(let i=0;i<3;i++){
        const choices=vscode.window.tabGroups.all.flatMap(g=>g.tabs)
            .filter(t=>samePath(t.input?.uri?.fsPath,file));
        if(!choices.length){
            const existing=await native({op:'snapshot'});
            return !existing.windows.some(w=>w.hwnd===entry.hwnd && isMatch(w.title,file));
        }
        if(choices.length!==1 || choices[0].isDirty) return false;
        try {
            if(await vscode.window.tabGroups.close(choices[0],true)) return true;
        } catch(e) {
            if(!String(e).includes('Invalid tab not found')) throw e;
        }
        await sleep(120);
    }
    return false;
}
module.exports={registerTransparencyGrid,createTransparencyGridRuntime,native,render,closeCurrentEditor,samePath,isMatch,validateLayout,readCommittedLayout,captureOwnedSnapshot,ensureUndoStack};
