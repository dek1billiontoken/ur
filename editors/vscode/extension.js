'use strict';
const vscode = require('vscode');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { LanguageClient } = require('vscode-languageclient/node');

let client;
let pending = Promise.resolve();

function compiler() {
  const exe = vscode.workspace.getConfiguration('isurus').get('executablePath', 'isurus').trim();
  if (exe === 'isurus' || path.isAbsolute(exe)) return exe;
  throw new Error('Set isurus.executablePath to isurus or an absolute file path.');
}

class IsurusDebugAdapterDescriptorFactory {
  createDebugAdapterDescriptor(_session) {
    return new vscode.DebugAdapterExecutable(compiler(), ['dap']);
  }
}

class IsurusDebugConfigurationProvider {
  resolveDebugConfiguration(folder, config) {
    if (!config.type && !config.request && !config.name) {
      const editor = vscode.window.activeTextEditor;
      if (editor && editor.document.languageId === 'isurus') {
        config.type = 'isurus';
        config.name = 'Isurus: Debug (Native DAP)';
        config.request = 'launch';
        config.program = editor.document.fileName;
        config.stopOnEntry = true;
      }
    }
    if (!config.program && config.request !== 'attach') {
      return vscode.window.showInformationMessage('Open an Isurus (.isr) file to debug.').then(() => undefined);
    }
    if (!config.backend) {
      config.backend = vscode.workspace.getConfiguration('isurus').get('debug.backend', 'auto');
    }
    if (!config.cwd) {
      config.cwd = folder ? folder.uri.fsPath : path.dirname(config.program || '.');
    }
    return config;
  }
}

function provideFormattingEdits(document) {
  if (!vscode.workspace.isTrusted || !vscode.workspace.getConfiguration('isurus').get('fmt.enable', true)) {
    return Promise.resolve([]);
  }
  return new Promise((resolve) => {
    const exe = compiler();
    execFile(exe, ['fmt', '--stdout', document.fileName], { maxBuffer: 10 * 1024 * 1024 }, (err, stdout) => {
      if (err || !stdout) return resolve([]);
      const fullRange = new vscode.Range(
        document.positionAt(0),
        document.positionAt(document.getText().length)
      );
      resolve([vscode.TextEdit.replace(fullRange, stdout)]);
    });
  });
}

function restart() {
  pending = pending.then(async () => {
    if (client?.needsStop()) await client.stop();
    client = undefined;
    if (!vscode.workspace.isTrusted ||
        !vscode.workspace.getConfiguration('isurus').get('languageServer.enabled', true)) return;
    client = new LanguageClient('isurus', 'Isurus Language Server',
      { command: compiler(), args: ['lsp'], options: { shell: false } },
      { documentSelector: [{ language: 'isurus', scheme: 'file' }, { language: 'isurus', scheme: 'untitled' }],
        initializationFailedHandler: () => false });
    await client.start();
  }).catch(() => {
    vscode.window.showWarningMessage('Could not start isurus lsp. Install Isurus or set isurus.executablePath, then restart the language server.',
      'Settings', 'Download Isurus').then(choice => {
      if (choice === 'Settings') vscode.commands.executeCommand('workbench.action.openSettings', 'isurus.executablePath');
      if (choice === 'Download Isurus') vscode.env.openExternal(vscode.Uri.parse('https://benthica.github.io/isurus/download'));
    });
  });
  return pending;
}

async function run(command, extraArgs = []) {
  const doc = vscode.window.activeTextEditor?.document;
  if (!vscode.workspace.isTrusted || doc?.languageId !== 'isurus' || doc.uri.scheme !== 'file') {
    return vscode.window.showInformationMessage('Open a saved Isurus file in a trusted workspace.');
  }
  if (doc.isDirty && !await doc.save()) return;
  const folder = vscode.workspace.getWorkspaceFolder(doc.uri);
  const cwd = folder?.uri.fsPath || path.dirname(doc.fileName);
  const exec = new vscode.ProcessExecution(compiler(), [command, doc.fileName, ...extraArgs], { cwd });
  const task = new vscode.Task({ type: 'isurus', command }, folder || vscode.TaskScope.Global,
    command, 'Isurus', exec);
  return vscode.tasks.executeTask(task);
}

async function debugCurrentFile() {
  const doc = vscode.window.activeTextEditor?.document;
  if (!vscode.workspace.isTrusted || doc?.languageId !== 'isurus' || doc.uri.scheme !== 'file') {
    return vscode.window.showInformationMessage('Open a saved Isurus file in a trusted workspace.');
  }
  if (doc.isDirty && !await doc.save()) return;
  const folder = vscode.workspace.getWorkspaceFolder(doc.uri);
  const backend = vscode.workspace.getConfiguration('isurus').get('debug.backend', 'auto');
  return vscode.debug.startDebugging(folder, {
    type: 'isurus',
    request: 'launch',
    name: 'Isurus: Debug (Native DAP)',
    program: doc.fileName,
    stopOnEntry: true,
    backend
  });
}

function activate(context) {
  const formatter = { provideDocumentFormattingEdits: provideFormattingEdits };
  const debugFactory = new IsurusDebugAdapterDescriptorFactory();
  const debugProvider = new IsurusDebugConfigurationProvider();

  context.subscriptions.push(
    vscode.debug.registerDebugAdapterDescriptorFactory('isurus', debugFactory),
    vscode.debug.registerDebugConfigurationProvider('isurus', debugProvider),
    vscode.languages.registerDocumentFormattingEditProvider({ language: 'isurus', scheme: 'file' }, formatter),
    vscode.commands.registerCommand('isurus.check', () => run('check')),
    vscode.commands.registerCommand('isurus.audit', () => run('audit')),
    vscode.commands.registerCommand('isurus.formatDocument', () =>
      vscode.commands.executeCommand('editor.action.formatDocument')),
    vscode.commands.registerCommand('isurus.generateDocs', () =>
      run('doc', ['--format', 'html', '--out-dir', 'docs'])),
    vscode.commands.registerCommand('isurus.runBenchmarks', () => run('bench')),
    vscode.commands.registerCommand('isurus.buildWasm', () => {
      const target = vscode.workspace.getConfiguration('isurus').get('wasm.defaultTarget', 'wasm32-wasi');
      return run('build', ['--target', target]);
    }),
    vscode.commands.registerCommand('isurus.debugCurrentFile', debugCurrentFile),
    vscode.commands.registerCommand('isurus.restart', restart),
    vscode.workspace.onDidGrantWorkspaceTrust(restart),
    vscode.workspace.onDidChangeConfiguration(event => {
      if (event.affectsConfiguration('isurus.executablePath') ||
          event.affectsConfiguration('isurus.languageServer.enabled')) restart();
    }));
  return restart();
}

async function deactivate() {
  await pending;
  if (client?.needsStop()) await client.stop();
}

module.exports = {
  activate,
  deactivate,
  IsurusDebugAdapterDescriptorFactory,
  IsurusDebugConfigurationProvider
};
