'use strict';
const vscode = require('vscode');
exports.activate = context => {
    if (process.platform !== 'win32') {
        vscode.window.showErrorMessage('Skynet Transparency Grid requires Windows.'); return;
    }
    const full = vscode.extensions.getExtension('screenmemory.screenmemory-skynet');
    if (full && full.isActive) {
        vscode.window.showWarningMessage('The full Skynet extension already provides Transparency Grid. Use one extension per profile.'); return;
    }
    require('./transparencyGrid.cjs').registerTransparencyGrid(context);
};
