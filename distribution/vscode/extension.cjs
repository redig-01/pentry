/* eslint-disable @typescript-eslint/no-require-imports */
/* global module, require */
const vscode = require('vscode');
const { TextDecoder } = require('node:util');
const { summarize } = require('./report.cjs');
module.exports.activate = (context) => {
  context.subscriptions.push(
    vscode.commands.registerCommand('pentry.review', async () => {
      const files = await vscode.window.showOpenDialog({
        canSelectMany: false,
        filters: { 'Pentry report': ['json'] },
      });
      if (!files?.length) return;
      try {
        const file = files[0];
        if ((await vscode.workspace.fs.stat(file)).size > 10000000)
          throw new Error('Choose a report smaller than 10 MB.');
        const json = new TextDecoder().decode(await vscode.workspace.fs.readFile(file));
        const doc = await vscode.workspace.openTextDocument({
          language: 'plaintext',
          content: summarize(JSON.parse(json)),
        });
        await vscode.window.showTextDocument(doc);
      } catch (error) {
        vscode.window.showErrorMessage(
          'Pentry: ' + (error instanceof SyntaxError ? 'Invalid JSON.' : error.message),
        );
      }
    }),
  );
};
