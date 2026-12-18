const vscode = require('vscode');
const path = require('node:path');
const cli = require('./cli');
const { reverseInterval, checkDocument, intervals } = require('./recovery');
const { randomUUID } = require('node:crypto');
const { approvals } = require('./approvals');
const { activityReport } = require('./activity');
const tests = require('./evidence');

function activate(context) {
  const { window, workspace, tasks, commands } = vscode;
  const keep = (...items) => context.subscriptions.push(...items);
  const binary = () => cli.executable(workspace.getConfiguration('agentguardLocal').get('executable'));
  const folders = () => workspace.workspaceFolders || [];
  const changed = new vscode.EventEmitter();
  const status = window.createStatusBarItem(vscode.StatusBarAlignment.Left, 30);
  const output = window.createOutputChannel('AgentGuard');
  const active = new Set();
  const channels = new Map();
  keep({ dispose: () => { for (const channel of channels.values()) channel.dispose(); } });
  const checks = new Map();
  const snapshots = new Map();
  const evidence = window.createOutputChannel('AgentGuard · Task results');
  keep(evidence, workspace.registerTextDocumentContentProvider('agentguard-checkpoint', {
    provideTextDocumentContent(uri) { return snapshots.get(uri.toString()); }
  }), workspace.onDidCloseTextDocument(doc => snapshots.delete(doc.uri.toString())));
  const provider = {
    onDidChangeTreeData: changed.event,
    getTreeItem: item => item,
    async getChildren(parent) {
      if (!workspace.isTrusted || !folders().length) return [];
      if (!parent && folders().length > 1) {
        return folders().map(folder => ({
          label: folder.name, folder, collapsibleState: vscode.TreeItemCollapsibleState.Collapsed
        }));
      }
      const folder = parent?.folder || folders()[0];
      try {
        const rows = await cli.preview(binary(), folder.uri.fsPath);
        return rows.map(row => ({
          label: '#' + row.id + '  ' + row.label,
          description: path.basename(row.agent) + ' · ' + new Date(row.ts).toLocaleString(),
          tooltip: 'Preview changes since this checkpoint. Session ' + row.session_id,
          iconPath: new vscode.ThemeIcon('history'),
          command: { command: 'agentguardLocal.preview', title: 'Preview', arguments: [folder, row.id] }
        }));
      } catch (err) {
        return [{ label: 'History unavailable', description: err.message.split('\n')[0],
          tooltip: err.message, iconPath: new vscode.ThemeIcon('warning') }];
      }
    }
  };
  const tree = window.createTreeView('agentguardLocal.history', { treeDataProvider: provider });

  function refresh() {
    changed.fire();
    status.text = active.size ? '$(terminal) AgentGuard · ' + active.size + ' running' : '$(play) AgentGuard';
    status.tooltip = 'Start a supervised CLI. Count includes only running CLI tasks launched here.';
    status.command = 'agentguardLocal.start';
    if (workspace.isTrusted && folders().length) status.show();
    else status.hide();
  }

  function register(name, action) {
    keep(commands.registerCommand('agentguardLocal.' + name, async (folder, id) => {
      if (!workspace.isTrusted || !folders().length) {
        return window.showInformationMessage('Open a trusted project folder first.');
      }
      try {
        if (!folder) folder = folders().length === 1 ? folders()[0] : await window.showWorkspaceFolderPick();
        if (folder && folders().some(f => f.uri.toString() === folder.uri.toString())) {
          return await action(folder, id);
        }
      } catch (err) {
        window.showErrorMessage(err.message);
      }
    }));
  }

  async function launch(folder, agent) {
    const config = workspace.getConfiguration('agentguardLocal');
    const args = ['doctor'];
    if (agent) {
      args[0] = 'run';
      args.push('--interactive', '--no-ui');
      const policy = config.get('policyFile');
      const seconds = config.get('maxSeconds');
      if (policy) {
        if (!path.isAbsolute(policy)) throw new Error('Select an absolute policy file path.');
        if (seconds) throw new Error('Specify the time limit in the policy or in settings, not both.');
        args.push('--policy', policy);
      } else if (seconds) args.push('--max-seconds', String(seconds));
      if (config.get('sandbox')) args.push('--sandbox');
      args.push('--', agent);
    }
    const program = binary();
    let channel;
    const options = { cwd: folder.uri.fsPath };
    if (agent && config.get('editorApprovals')) {
      channel = await approvals(async request => {
        const question = folder.name + ' · ' + path.basename(agent) + ' requests ' +
          request.method + ' ' + request.host + ' · detected secret matches: ' + request.hits;
        return await window.showWarningMessage(question, 'Block', 'Allow once') === 'Allow once';
      });
      args.splice(1, 1, '--editor-port', String(channel.port));
      options.env = { AGENTGUARD_EDITOR_KEYS: channel.keys };
    }
    const task = new vscode.Task(
      { type: 'agentguardLocal', agent: agent || '' }, folder,
      agent ? 'Run ' + path.basename(agent) : 'Diagnostics', 'AgentGuard',
      new vscode.ProcessExecution(program, args, options)
    );
    task.presentationOptions = { focus: true, panel: vscode.TaskPanelKind.New };
    try {
      const execution = await tasks.executeTask(task);
      if (channel) channels.set(execution, channel);
    } catch (error) {
      channel?.dispose();
      throw error;
    }
  }

  register('start', async folder => {
    if ([...active].some(run => run.task.scope?.uri?.toString() === folder.uri.toString())) {
      const answer = await window.showWarningMessage(
        'Another supervised CLI is running in this folder. Both can change the same files.',
        { modal: true }, 'Run alongside it'
      );
      if (!answer) return;
    }
    const choices = cli.agents.map(name => ({ label: name, detail: cli.findBinary(name) }))
      .filter(choice => choice.detail);
    if (!choices.length) throw new Error('No Claude Code, Codex or Gemini CLI found on PATH.');
    const pick = await window.showQuickPick(choices, {
      title: 'Run in ' + folder.name, placeHolder: 'Approvals appear in the terminal. Only this CLI is supervised.'
    });
    if (pick) await launch(folder, pick.detail);
  });
  register('doctor', folder => launch(folder));
  register('setup', async folder => {
    const settings = workspace.getConfiguration('agentguardLocal');
    const installed = cli.agents.filter(name => cli.findBinary(name));
    const details = [
      'Project: ' + folder.uri.fsPath,
      'CLI: ' + binary(),
      'Agents on PATH: ' + (installed.join(', ') || 'none'),
      'Approvals: ' + (settings.get('editorApprovals') ? 'VS Code' : 'terminal'),
      'Sandbox: ' + (settings.get('sandbox') ? 'requested' : 'off'),
      'Policy: ' + (settings.get('policyFile') || 'no policy file'),
      'Timer: ' + (settings.get('policyFile') ? 'see policy' : settings.get('maxSeconds') ? settings.get('maxSeconds') + 's' : 'off'),
      'Only the launched CLI is supervised. File scopes depend on compatible installed hooks.'
    ];
    const choice = await window.showInformationMessage('Review AgentGuard setup',
      { modal: true, detail: details.join('\n') }, 'Choose CLI', 'Settings', 'Diagnostics');
    if (choice === 'Settings') await commands.executeCommand('workbench.action.openSettings', '@ext:akshatrawat095.agentguard-local');
    if (choice === 'Choose CLI') await commands.executeCommand('agentguardLocal.start', folder);
    if (choice === 'Diagnostics') await launch(folder);
  });
  const verifying = new Set();
  register('evidence', async folder => {
    const cwd = folder.uri.fsPath;
    const choice = await window.showQuickPick(Object.entries(tests.runners).map(([kind, runner]) => ({
      label: runner.name, description: [kind, ...runner.args].join(' '), kindId: kind
    })), {placeHolder: 'Select a test suite or review its most recent run'});
    if (!choice) return;
    const key = choice.kindId + ':' + folder.uri.toString();
    let record = context.workspaceState.get(key);
    if (verifying.has(key)) throw new Error('A test run is already in progress for this folder.');
    const actions = record ? ['Run local tests', 'Review last run'] : ['Run local tests'];
    const answer = await window.showWarningMessage('Verify ' + choice.label + ' workspace in ' + cwd + '?',
      { modal: true, detail: choice.description + '\nThis runs project code directly, outside agent supervision.' }, ...actions);
    if (!answer) return;
    if (answer === 'Run local tests') {
      if (verifying.has(key)) return;
      verifying.add(key);
      try {
        record = await window.withProgress({ location: vscode.ProgressLocation.Notification,
          title: 'AgentGuard · Running ' + choice.label + ' tests in ' + folder.name }, () => tests.verify(cwd, choice.kindId));
        await context.workspaceState.update(key, record);
      } finally {
        verifying.delete(key);
      }
    }
    evidence.appendLine(cwd);
    evidence.appendLine(await tests.review(cwd, record));
    evidence.show(true);
  });
  register('statement', async folder => {
    const selected = await window.showOpenDialog({canSelectMany:false, filters:{JSON:['json']},
      openLabel:'Compare session charges locally'});
    if (!selected?.length) return;
    const stat = await workspace.fs.stat(selected[0]);
    if (stat.type !== vscode.FileType.File || stat.size > 1024 * 1024) {
      throw new Error('Choose a regular JSON statement up to 1 MiB.');
    }
    const bytes = await workspace.fs.readFile(selected[0]);
    let statement;
    try { statement = JSON.parse(Buffer.from(bytes).toString('utf8')); }
    catch { throw new Error('Invalid billing JSON. Check the extension guide for the expected fields.'); }
    const rows = await cli.activity(binary(), folder.uri.fsPath);
    const report = require('./activity').compareCharges(rows, statement);
    output.clear();
    output.appendLine(report);
    output.show(true);
  });
  register('activity', async folder => {
    const rows = await cli.activity(binary(), folder.uri.fsPath);
    output.clear();
    output.appendLine(folder.uri.fsPath);
    output.appendLine(activityReport(rows));
    output.show(true);
    return rows;
  });
  register('verify', async folder => {
    const available = (await tasks.fetchTasks()).filter(task =>
      task.scope?.uri?.toString() === folder.uri.toString() &&
      ['test', 'build'].includes(task.group?.id)
    );
    if (!available.length) return window.showInformationMessage('Configure a VS Code build or test task in this folder first.');
    const picked = await window.showQuickPick(available.map(task => ({
      label: task.name, description: task.source, task
    })), { title: 'Run a workspace task directly, outside agent supervision' });
    if (!picked) return;
    const run = await tasks.executeTask(picked.task);
    checks.set(run, { start: Date.now(), name: picked.task.name, folder: folder.uri.fsPath });
  });
  keep(tasks.onDidEndTaskProcess(({execution, exitCode}) => {
    const check = checks.get(execution);
    if (!check) return;
    checks.delete(execution);
    const result = exitCode === undefined ? 'exit unknown' : 'exit ' + exitCode;
    evidence.appendLine([new Date().toISOString(), check.folder, check.name, result,
      (Date.now() - check.start) + ' ms'].join(' · '));
    evidence.show(true);
  }));

  async function choosePlan(folder, id) {
    const cwd = folder.uri.fsPath;
    const file = binary();
    if (id === undefined) {
      const rows = await cli.preview(file, cwd);
      if (!rows.length) {
        window.showInformationMessage('No checkpoints for this folder.');
        return;
      }
      const choice = await window.showQuickPick(rows.map(row => ({
        label: '#' + row.id + ' ' + row.label, description: new Date(row.ts).toLocaleString(), id: row.id
      })), { title: 'Preview a rewind in ' + folder.name });
      if (!choice) return;
      id = choice.id;
    }
    return cli.preview(file, cwd, id);
  }
  register('preview', async (folder, id) => {
    const plan = await choosePlan(folder, id);
    if (!plan) return;
    output.clear();
    output.appendLine(folder.uri.fsPath);
    output.appendLine(cli.report(plan));
    output.show(true);
    return plan;
  });
  async function compare(folder, plan, rel) {
    if (!plan.replace.includes(rel)) throw new Error('File is outside this comparison.');
    const text = await cli.preview(binary(), folder.uri.fsPath, plan.checkpoint_id, rel);
    const current = vscode.Uri.joinPath(folder.uri, rel);
    const saved = current.with({ scheme: 'agentguard-checkpoint', query: String(plan.checkpoint_id) });
    snapshots.set(saved.toString(), text);
    await commands.executeCommand('vscode.diff', saved, current,
      path.basename(rel) + ' · Checkpoint ' + plan.checkpoint_id + ' ↔ Editor');
    return saved;
  }
  register('diff', async (folder, id) => {
    const plan = await choosePlan(folder, id);
    if (!plan) return;
    const files = plan.replace.filter(name => !path.basename(name).toLowerCase().startsWith('.env'));
    if (!files.length) return window.showInformationMessage('No modified files available for comparison.');
    const rel = await window.showQuickPick(files, { title: 'Compare a modified text file with the checkpoint' });
    if (!rel) return;
    await compare(folder, plan, rel);
  });

  async function prepareRecovery(folder, start, end, rel) {
    const cwd = folder.uri.fsPath;
    const file = binary();
    const history = await cli.preview(file, cwd);
    if (!intervals(history, start).some(row => row.id === end)) {
      throw new Error('Choose two checkpoints from the same session in chronological order.');
    }
    const before = await cli.preview(file, cwd, start, rel);
    const after = await cli.preview(file, cwd, end, rel);
    const uri = vscode.Uri.joinPath(folder.uri, rel);
    const document = await workspace.openTextDocument(uri);
    const version = document.version;
    const disk = await workspace.fs.readFile(uri);
    checkDocument(document, version, disk);
    const proposed = await reverseInterval(before, after, document.getText());
    if (proposed === document.getText()) throw new Error('These edits have already been reversed.');
    const suggestion = uri.with({ scheme: 'agentguard-checkpoint', query: randomUUID() });
    snapshots.set(suggestion.toString(), proposed);
    await commands.executeCommand('vscode.diff', uri, suggestion,
      path.basename(rel) + ' · Current ↔ Proposed recovery');
    return { document, version, proposed };
  }

  register('recover', async (folder, id) => {
    const plan = await choosePlan(folder, id);
    if (!plan) return;
    const history = await cli.preview(binary(), folder.uri.fsPath);
    const ends = intervals(history, plan.checkpoint_id);
    if (!ends.length) throw new Error('Select an earlier checkpoint. Recovery needs a later checkpoint in that session.');
    const end = await window.showQuickPick(ends.map(row => ({
      label: '#' + row.id + ' ' + row.label, description: new Date(row.ts).toLocaleString(), id: row.id
    })), { title: 'Reverse changes from #' + plan.checkpoint_id + ' up to which checkpoint?' });
    if (!end) return;
    const rel = await window.showQuickPick(plan.replace.filter(name => !path.basename(name).toLowerCase().startsWith('.env')),
      { title: 'Select one existing text file. Edits inside this interval may include your own.' });
    if (!rel) return;
    const { document, version, proposed } = await prepareRecovery(folder, plan.checkpoint_id, end.id, rel);
    const choice = await window.showWarningMessage(
      'Apply the proposed edit to ' + rel + '? All changes in the interval are included, regardless of author. Auto Save may write it to disk.',
      'Apply reviewed edit', 'Cancel');
    if (choice !== 'Apply reviewed edit') return;
    await applyRecovery(document, version, proposed);
    refresh();
  });

  keep(status, output, changed, tree,
    commands.registerCommand('agentguardLocal.refresh', refresh),
    workspace.onDidChangeWorkspaceFolders(refresh),
    workspace.onDidChangeConfiguration(event => {
      if (event.affectsConfiguration('agentguardLocal')) refresh();
    }),
    tasks.onDidStartTaskProcess(({ execution }) => {
      const def = execution.task.definition;
      if (def.type === 'agentguardLocal' && def.agent) {
        active.add(execution);
        refresh();
      }
    }),
    tasks.onDidEndTask(({ execution }) => {
      channels.get(execution)?.dispose();
      channels.delete(execution);
      const check = checks.get(execution);
      if (check) {
        checks.delete(execution);
        evidence.appendLine(check.name + ' · no process exit code reported');
        evidence.show(true);
      }
      if (active.delete(execution)) refresh();
    })
  );
  const poll = setInterval(() => {
    if (active.size && tree.visible) changed.fire();
  }, 10000);
  keep({ dispose: () => clearInterval(poll) });
  refresh();
  return { compare, prepareRecovery };
}

async function applyRecovery(document, version, proposed) {
  const editor = await vscode.window.showTextDocument(document, { preview: false, preserveFocus: false });
  checkDocument(document, version, await vscode.workspace.fs.readFile(document.uri));
  const range = new vscode.Range(document.positionAt(0), document.positionAt(document.getText().length));
  const applied = await editor.edit(edit => edit.replace(range, proposed), {
    undoStopBefore: true, undoStopAfter: true
  });
  if (!applied) throw new Error('VS Code declined the edit. Review a new preview.');
}

module.exports = { activate, applyRecovery };
