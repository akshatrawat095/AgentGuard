const assert = require('node:assert/strict');
const vscode = require('vscode');

async function exercise() {
  const extension = vscode.extensions.getExtension('akshatrawat095.agentguard-local');
  assert.ok(extension);
  const { compare, prepareRecovery } = await extension.activate();
  const commands = await vscode.commands.getCommands(true);
  for (const cmd of extension.packageJSON.contributes.commands) {
    assert.ok(commands.includes(cmd.command), cmd.command);
  }
  const folder = vscode.workspace.workspaceFolders[0];
  const plan = await vscode.commands.executeCommand('agentguardLocal.preview', folder, 1);
  assert.deepEqual(plan.replace, ['example.txt']);
  assert.deepEqual(plan.remove, ['later.txt']);
  assert.deepEqual(plan.recreate, []);
  const snapshot = await compare(folder, plan, 'example.txt');
  const saved = await vscode.workspace.openTextDocument(snapshot);
  assert.equal(saved.getText(), 'before\nmiddle\nunchanged\nfooter\n');
  const live = vscode.Uri.joinPath(folder.uri, 'example.txt');
  const edited = 'agent\nmiddle\nunchanged\nmy own edit\n';
  assert.equal(Buffer.from(await vscode.workspace.fs.readFile(live)).toString(), edited);
  assert.ok(vscode.window.tabGroups.all.flatMap(group => group.tabs).some(tab =>
    tab.input instanceof vscode.TabInputTextDiff && tab.input.original.toString() === snapshot.toString()
  ));
  const result = await prepareRecovery(folder, 1, 2, 'example.txt');
  assert.equal(result.proposed, 'before\nmiddle\nunchanged\nmy own edit\n');
  assert.equal(result.document.getText(), edited);
  const { applyRecovery } = require('../extension');
  await applyRecovery(result.document, result.version, result.proposed);
  assert.equal(result.document.getText(), result.proposed);
  await assert.rejects(applyRecovery(result.document, result.version, edited), /File changed/);
  // VS Code can resolve the command before the extension host sees the edit.
  await vscode.window.showTextDocument(result.document, { preview: false, preserveFocus: false });
  await vscode.commands.executeCommand('workbench.action.focusActiveEditorGroup');
  assert.ok(vscode.window.activeTextEditor?.document === result.document, 'Recovery editor must have focus');
  await vscode.commands.executeCommand('undo');
  const deadline = Date.now() + 4000;
  while (result.document.getText() !== edited && Date.now() < deadline) {
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  assert.equal(result.document.getText(), edited);
  assert.equal(Buffer.from(await vscode.workspace.fs.readFile(live)).toString(), edited);
  const activity = await vscode.commands.executeCommand('agentguardLocal.activity', folder);
  assert.ok(activity[0].observed_paths.includes('example.txt'));
  if (process.env.AGENTGUARD_TEST_OUTPUT) {
    require('node:fs').writeFileSync(process.env.AGENTGUARD_TEST_OUTPUT, JSON.stringify(plan), {flag: 'wx'});
  }
  console.log('AgentGuard VS Code extension host smoke test passed');
}

async function run() {
  try {
    await exercise();
  } catch (error) {
    if (process.env.AGENTGUARD_TEST_OUTPUT) {
      require('node:fs').writeFileSync(process.env.AGENTGUARD_TEST_OUTPUT + '.error', error.stack, {flag: 'wx'});
    }
    throw error;
  }
}

module.exports = { run };
