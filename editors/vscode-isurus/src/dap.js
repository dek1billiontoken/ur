'use strict';

const path = require('node:path');
const vscode = require('vscode');

function getIsurusBinary() {
  const cfg = vscode.workspace.getConfiguration('isurus');
  const val = (cfg.get('lsp.path', 'isurus') || 'isurus').trim();
  return val || 'isurus';
}

class IsurusDebugAdapterDescriptorFactory {
  createDebugAdapterDescriptor(_session) {
    return new vscode.DebugAdapterExecutable(getIsurusBinary(), ['dap']);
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
      return vscode.window
        .showInformationMessage('Open an Isurus (.isr) file to debug.')
        .then(() => undefined);
    }
    if (!config.backend) {
      config.backend = vscode.workspace
        .getConfiguration('isurus')
        .get('debug.backend', 'auto');
    }
    if (!config.cwd) {
      config.cwd = folder ? folder.uri.fsPath : path.dirname(config.program || '.');
    }
    return config;
  }
}

function runIsurusTask(subcommand, extraArgs = []) {
  const doc = vscode.window.activeTextEditor?.document;
  if (!vscode.workspace.isTrusted || !doc || doc.languageId !== 'isurus' || doc.uri.scheme !== 'file') {
    return vscode.window.showInformationMessage('Open a saved Isurus file in a trusted workspace.');
  }
  const folder = vscode.workspace.getWorkspaceFolder(doc.uri);
  const cwd = folder?.uri.fsPath || path.dirname(doc.fileName);
  const exec = new vscode.ProcessExecution(getIsurusBinary(), [subcommand, doc.fileName, ...extraArgs], { cwd });
  const task = new vscode.Task(
    { type: 'isurus', command: subcommand },
    folder || vscode.TaskScope.Global,
    subcommand,
    'Isurus',
    exec
  );
  return vscode.tasks.executeTask(task);
}

function registerDapAndDx(context) {
  context.subscriptions.push(
    vscode.debug.registerDebugAdapterDescriptorFactory('isurus', new IsurusDebugAdapterDescriptorFactory()),
    vscode.debug.registerDebugConfigurationProvider('isurus', new IsurusDebugConfigurationProvider()),
    vscode.commands.registerCommand('isurus.generateDocs', () =>
      runIsurusTask('doc', ['--format', 'html', '--out-dir', 'docs'])
    ),
    vscode.commands.registerCommand('isurus.runBenchmarks', () =>
      runIsurusTask('bench')
    ),
    vscode.commands.registerCommand('isurus.buildWasm', () => {
      const target = vscode.workspace.getConfiguration('isurus').get('wasm.defaultTarget', 'wasm32-wasi');
      return runIsurusTask('build', ['--target', target]);
    }),
    vscode.commands.registerCommand('isurus.debugCurrentFile', () => {
      const doc = vscode.window.activeTextEditor?.document;
      if (!vscode.workspace.isTrusted || !doc || doc.languageId !== 'isurus' || doc.uri.scheme !== 'file') {
        return vscode.window.showInformationMessage('Open a saved Isurus file in a trusted workspace.');
      }
      const folder = vscode.workspace.getWorkspaceFolder(doc.uri);
      const backend = vscode.workspace.getConfiguration('isurus').get('debug.backend', 'auto');
      return vscode.debug.startDebugging(folder, {
        type: 'isurus',
        request: 'launch',
        name: 'Isurus: Debug (Native DAP)',
        program: doc.fileName,
        stopOnEntry: true,
        backend,
      });
    })
  );
}

module.exports = {
  IsurusDebugAdapterDescriptorFactory,
  IsurusDebugConfigurationProvider,
  registerDapAndDx,
};
