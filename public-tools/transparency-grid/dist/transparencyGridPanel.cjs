"use strict";
const crypto = require('node:crypto');
const path = require('node:path');
const vscode = require('vscode');

const VALID_MSG_TYPES = new Set(['ready','draftChange','pickFiles','setPage','refreshMonitors','apply','restore','discardDraft']);

function validatePanelMessage(msg) {
    if (!msg || typeof msg !== 'object' || Array.isArray(msg)) return { ok: false, error: 'Message must be a plain object' };
    if (typeof msg.type !== 'string' || !VALID_MSG_TYPES.has(msg.type)) return { ok: false, error: `Unknown message type: ${String(msg.type)}` };
    if (msg.type === 'draftChange') {
        const value = { type: 'draftChange' };
        if (Object.prototype.hasOwnProperty.call(msg, 'maxTilesPerMonitor')) {
            const tiles = Number(msg.maxTilesPerMonitor);
            if (!Number.isInteger(tiles) || tiles < 1 || tiles > 4) return { ok: false, error: 'maxTilesPerMonitor must be an integer 1..4' };
            value.maxTilesPerMonitor = tiles;
        }
        if (Object.prototype.hasOwnProperty.call(msg, 'startSide')) {
            if (msg.startSide !== 'left' && msg.startSide !== 'right') return { ok: false, error: 'startSide must be left or right' };
            value.startSide = msg.startSide;
        }
        if (Object.keys(value).length === 1) return { ok: false, error: 'Draft must change tiles or starting side' };
        return { ok: true, value };
    }
    if (msg.type === 'setPage') {
        const page = Number(msg.page);
        if (!Number.isInteger(page) || page < 1) return { ok: false, error: 'page must be a positive integer' };
        return { ok: true, value: { type: 'setPage', page } };
    }
    return { ok: true, value: { type: msg.type } };
}

function createPanelController(deps) {
    const { native, readCommittedLayout, validateLayout, getSession, applyFromPanel, restorePreviousLayout, pickFiles } = deps;
    let committed = readCommittedLayout();
    let draft = { ...committed };
    let files = getSession()?.files ? [...getSession().files] : [];
    let page = getSession()?.page || 1;

    async function buildPreviewState() {
        committed = readCommittedLayout();
        const snap = await native({ op: 'snapshot' });
        const monitors = (snap.monitors && snap.monitors.length)
            ? snap.monitors
            : (snap.areas || []).map((a, i) => ({ number: i + 1, work: a, width: a[2] - a[0], height: a[3] - a[1] }));
        let plan = [], previewError = null;
        if (files.length > 0 && monitors.length > 0) {
            try { plan = await native({ op: 'plan', files, layout: validateLayout(draft) }); }
            catch (e) { previewError = String(e.message || e); }
        }
        const totalPages = Math.max(1, plan.length);
        if (page > totalPages) page = totalPages;
        const activeRows = (plan[page - 1] || []).map((row, idx) => ({
            slot: idx + 1, file: row.file, name: path.basename(row.file), monitor: row.monitor, rect: row.rect, maximize: Boolean(row.maximize)
        }));
        const session = getSession();
        return {
            committed, draft,
            isDirty: draft.maxTilesPerMonitor !== committed.maxTilesPerMonitor || draft.startSide !== committed.startSide,
            monitors, files: files.map(f => ({ path: f, name: path.basename(f) })),
            page, totalPages, activeRows,
            canApply: files.length > 0 && monitors.length > 0 && !previewError,
            canUndo: Boolean(session && Array.isArray(session.undoStack) && session.undoStack.length > 0),
            ownedCount: session ? session.owned.size : 0, previewError
        };
    }

    async function processMessage(rawMsg) {
        const parsed = validatePanelMessage(rawMsg);
        if (!parsed.ok) return { type: 'error', error: parsed.error };
        const msg = parsed.value;
        switch (msg.type) {
            case 'ready':
            case 'refreshMonitors': return { type: 'state', state: await buildPreviewState() };
            case 'draftChange':
                draft = validateLayout({
                    maxTilesPerMonitor: msg.maxTilesPerMonitor ?? draft.maxTilesPerMonitor,
                    startSide: msg.startSide ?? draft.startSide
                });
                page = 1; return { type: 'state', state: await buildPreviewState() };
            case 'discardDraft':
                draft = { ...readCommittedLayout() }; page = 1; return { type: 'state', state: await buildPreviewState() };
            case 'setPage':
                page = msg.page; return { type: 'state', state: await buildPreviewState() };
            case 'pickFiles': {
                const selected = await pickFiles();
                if (selected && selected.length) { files = selected; page = 1; }
                return { type: 'state', state: await buildPreviewState() };
            }
            case 'apply': {
                const res = await applyFromPanel({ files, page, layout: draft });
                committed = readCommittedLayout();
                if (!(res?.ok === true || (res?.ok === undefined && res?.result?.ok === true))) {
                    return { type: 'error', error: res?.reason || res?.error || 'Layout could not be applied', state: await buildPreviewState() };
                }
                draft = { ...committed };
                return { type: 'applied', result: res, state: await buildPreviewState() };
            }
            case 'restore': {
                const res = await restorePreviousLayout();
                committed = readCommittedLayout();
                if (res && res.ok) { draft = { ...committed }; page = getSession()?.page || 1; }
                return { type: 'restored', result: res, state: await buildPreviewState() };
            }
        }
    }
    // Native layout planning is asynchronous. Process messages in arrival order so each
    // reply describes one coherent draft, and Apply cannot erase a later draft change.
    let messageQueue = Promise.resolve();
    function handleMessage(rawMsg) {
        const current = messageQueue.then(() => processMessage(rawMsg));
        messageQueue = current.catch(() => {});
        return current;
    }
    return { buildPreviewState, handleMessage };
}

function renderHtml(webview, nonce) {
    return `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}';" />
<title>Transparency Grid</title><style nonce="${nonce}">
body{font-family:var(--vscode-font-family);color:var(--vscode-foreground);background:var(--vscode-editor-background);margin:0;padding:16px}
main{max-width:960px;margin:0 auto;display:grid;gap:16px}.bar{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between}
fieldset{border:1px solid var(--vscode-panel-border);border-radius:6px;padding:12px;margin:0}legend{font-weight:600;padding:0 6px}
.seg{display:inline-flex;gap:6px}button{font:inherit;padding:6px 12px;border-radius:4px;cursor:pointer;background:var(--vscode-button-secondaryBackground);color:var(--vscode-button-secondaryForeground);border:1px solid var(--vscode-button-border,transparent)}
button[aria-pressed="true"],button.primary{background:var(--vscode-button-background);color:var(--vscode-button-foreground);font-weight:600}
button:disabled{opacity:.45;cursor:not-allowed}button:focus-visible{outline:2px solid var(--vscode-focusBorder);outline-offset:2px}
.monitors{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px}.mon{border:1px solid var(--vscode-panel-border);border-radius:6px;padding:10px;background:var(--vscode-sideBar-background)}
.mon-head{display:flex;justify-content:space-between;font-size:12px;margin-bottom:8px}.canvas{position:relative;width:100%;aspect-ratio:16/9;border:1px dashed var(--vscode-panel-border);background:var(--vscode-editor-background);overflow:hidden}
.slot{position:absolute;box-sizing:border-box;border:2px solid var(--vscode-focusBorder);background:var(--vscode-editor-selectionBackground);padding:4px;font-size:11px;display:flex;flex-direction:column;justify-content:space-between}
.meta{font-size:12px;color:var(--vscode-descriptionForeground)}.status{min-height:20px;font-size:12px;padding:6px 10px;border-radius:4px;background:var(--vscode-editorWidget-background);border:1px solid var(--vscode-panel-border)}
</style></head><body><main>
<header class="bar"><div><h1 style="margin:0;font-size:18px">Transparency Grid</h1><div id="committedMeta" class="meta"></div></div>
<div class="seg"><button id="btnPick" type="button">Select Files...</button><button id="btnRefresh" type="button">Re-detect Monitors</button></div></header>
<section class="bar" aria-label="Draft Layout Controls">
<fieldset><legend>Tiles per monitor (Draft)</legend><div class="seg" role="group" aria-label="Tiles per monitor">
<button type="button" class="tile-btn" data-tiles="1" aria-pressed="false">1</button><button type="button" class="tile-btn" data-tiles="2" aria-pressed="false">2</button>
<button type="button" class="tile-btn" data-tiles="3" aria-pressed="false">3</button><button type="button" class="tile-btn" data-tiles="4" aria-pressed="false">4</button></div></fieldset>
<fieldset><legend>Starting side (Draft)</legend><div class="seg" role="group" aria-label="Starting side">
<button type="button" class="side-btn" data-side="left" aria-pressed="false">Left</button><button type="button" class="side-btn" data-side="right" aria-pressed="false">Right</button></div></fieldset>
<fieldset><legend>Pagination</legend><div class="seg" role="group" aria-label="Preview and grid page">
<button id="btnPrev" type="button" aria-label="Previous page">Prev</button><span id="pageLabel">Page 1 / 1</span><button id="btnNext" type="button" aria-label="Next page">Next</button></div></fieldset>
</section><section aria-label="Detected Monitor Order and Numbered Slot Preview"><div id="monitors" class="monitors"></div>
<p class="meta">Preview is read-only and never moves windows. Click Apply Layout to commit settings and tile.</p></section>
<footer class="bar"><div class="seg"><button id="btnApply" type="button" class="primary">Apply Layout</button><button id="btnUndo" type="button">Restore / Undo</button><button id="btnDiscard" type="button">Reset Draft</button></div>
<div id="status" class="status" role="status" aria-live="polite">Ready.</div></footer></main>
<script nonce="${nonce}">
const vscode=acquireVsCodeApi();let state=null;const $=id=>document.getElementById(id);
function render(s){state=s;$('committedMeta').textContent='Committed: '+s.committed.maxTilesPerMonitor+' tile(s)/monitor, '+s.committed.startSide+' start'+(s.isDirty?' (unsaved draft)':' (in sync)')+' | Files: '+s.files.length+' | Owned: '+s.ownedCount;
document.querySelectorAll('.tile-btn').forEach(b=>b.setAttribute('aria-pressed',String(Number(b.dataset.tiles)===s.draft.maxTilesPerMonitor)));
document.querySelectorAll('.side-btn').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.side===s.draft.startSide)));
$('pageLabel').textContent='Page '+s.page+' / '+s.totalPages;$('btnPrev').disabled=s.page<=1;$('btnNext').disabled=s.page>=s.totalPages;
$('btnApply').disabled=!s.canApply;$('btnUndo').disabled=!s.canUndo;$('btnDiscard').disabled=!s.isDirty;
const w=$('monitors');w.innerHTML='';s.monitors.forEach(m=>{const c=document.createElement('div');c.className='mon';
const h=document.createElement('div');h.className='mon-head';h.innerHTML='<strong>Monitor '+m.number+'</strong><span>'+m.width+'x'+m.height+'</span>';
const cv=document.createElement('div');cv.className='canvas';const[wx,wy,wr,wb]=m.work;const mw=Math.max(1,wr-wx),mh=Math.max(1,wb-wy);
s.activeRows.filter(r=>r.monitor===m.number).forEach(r=>{const[rx,ry,rr,rb]=r.rect;const sl=document.createElement('div');sl.className='slot';
sl.style.left=(((rx-wx)/mw)*100)+'%';sl.style.top=(((ry-wy)/mh)*100)+'%';sl.style.width=(((rr-rx)/mw)*100)+'%';sl.style.height=(((rb-ry)/mh)*100)+'%';
const b=document.createElement('strong');b.textContent='#'+r.slot+(r.maximize?' (FULL)':'');const n=document.createElement('span');n.textContent=r.name;sl.append(b,n);cv.appendChild(sl);});
c.append(h,cv);w.appendChild(c);});if(s.previewError)$('status').textContent='Preview error: '+s.previewError;}
document.querySelectorAll('.tile-btn').forEach(b=>b.addEventListener('click',()=>state&&vscode.postMessage({type:'draftChange',maxTilesPerMonitor:Number(b.dataset.tiles)})));
document.querySelectorAll('.side-btn').forEach(b=>b.addEventListener('click',()=>state&&vscode.postMessage({type:'draftChange',startSide:b.dataset.side})));
$('btnPick').addEventListener('click',()=>vscode.postMessage({type:'pickFiles'}));$('btnRefresh').addEventListener('click',()=>vscode.postMessage({type:'refreshMonitors'}));
$('btnPrev').addEventListener('click',()=>state&&vscode.postMessage({type:'setPage',page:Math.max(1,state.page-1)}));
$('btnNext').addEventListener('click',()=>state&&vscode.postMessage({type:'setPage',page:Math.min(state.totalPages,state.page+1)}));
$('btnApply').addEventListener('click',()=>{$('status').textContent='Applying...';vscode.postMessage({type:'apply'});});
$('btnUndo').addEventListener('click',()=>{$('status').textContent='Restoring...';vscode.postMessage({type:'restore'});});
$('btnDiscard').addEventListener('click',()=>vscode.postMessage({type:'discardDraft'}));
window.addEventListener('message',ev=>{const m=ev.data;if(m.state)render(m.state);if(m.type==='applied'){const hidden=(m.result?.result?.tiles||[]).filter(t=>t.occluded).length;$('status').textContent='Applied page '+m.result.page+(hidden?' - '+hidden+' editor(s) partly covered; no other app was moved.':'');}if(m.type==='restored')$('status').textContent=m.result.ok?'Restored previous owned layout.':'Restore partial: '+JSON.stringify(m.result);if(m.type==='error')$('status').textContent='Error: '+m.error;});
vscode.postMessage({type:'ready'});</script></body></html>`;
}

let activePanel;
function openTransparencyGridPanel(ctx, deps) {
    if (activePanel) { activePanel.reveal(vscode.ViewColumn.Active); return activePanel; }
    const panel = vscode.window.createWebviewPanel('screenmemory.transparencyGridPanel', 'Transparency Grid', vscode.ViewColumn.Active, { enableScripts: true, retainContextWhenHidden: true });
    activePanel = panel; panel.onDidDispose(() => { activePanel = undefined; });
    panel.webview.html = renderHtml(panel.webview, crypto.randomBytes(16).toString('hex'));
    const controller = createPanelController({
        ...deps,
        pickFiles: async () => {
            const uris = await vscode.window.showOpenDialog({ canSelectMany: true, canSelectFiles: true, openLabel: 'Use in Transparency Grid' });
            return uris ? uris.map(u => u.fsPath) : [];
        }
    });
    panel.webview.onDidReceiveMessage(async msg => {
        try { panel.webview.postMessage(await controller.handleMessage(msg)); }
        catch (e) {
            let state;
            try { state = await controller.buildPreviewState(); } catch {}
            panel.webview.postMessage({ type: 'error', error: String(e.message || e), state });
        }
    }, undefined, ctx.subscriptions);
    return panel;
}

module.exports = { openTransparencyGridPanel, createPanelController, validatePanelMessage, renderHtml };
