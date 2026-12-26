'use strict';

const vscode = require('vscode');
const { spawn } = require('child_process');

const LANGUAGE_ID = 'isurus';
const SELECTOR = { language: LANGUAGE_ID, scheme: 'file' };

/**
 * Minimal zero-dependency JSON-RPC 2.0 stdio client for `isurus lsp`.
 */
class IsurusLspClient {
  constructor(command, outputChannel, diagnostics) {
    this.command = command;
    this.outputChannel = outputChannel;
    this.diagnostics = diagnostics;
    this.proc = null;
    this.buffer = Buffer.alloc(0);
    this.nextId = 1;
    this.pending = new Map();
    this.initialized = false;
    this.disposed = false;
  }

  start() {
    if (this.proc || this.disposed) {
      return Promise.resolve();
    }
    this.outputChannel.appendLine(`[isurus-lsp] Starting: ${this.command} lsp`);
    try {
      this.proc = spawn(this.command, ['lsp'], {
        stdio: ['pipe', 'pipe', 'pipe'],
      });
    } catch (err) {
      this.outputChannel.appendLine(`[isurus-lsp] Failed to spawn: ${err.message}`);
      return Promise.reject(err);
    }

    this.proc.stdout.on('data', (chunk) => this._onData(chunk));
    this.proc.stderr.on('data', (chunk) => {
      const text = chunk.toString('utf8').trim();
      if (text) {
        this.outputChannel.appendLine(`[isurus-lsp stderr] ${text}`);
      }
    });
    this.proc.on('error', (err) => {
      this.outputChannel.appendLine(`[isurus-lsp] Process error: ${err.message}`);
      this._rejectAll(err);
      this.proc = null;
      this.initialized = false;
    });
    this.proc.on('exit', (code, signal) => {
      this.outputChannel.appendLine(
        `[isurus-lsp] Exited (code=${code}, signal=${signal || 'none'})`
      );
      this._rejectAll(new Error(`isurus lsp exited with code ${code}`));
      this.proc = null;
      this.initialized = false;
    });

    const rootFolders = vscode.workspace.workspaceFolders;
    const rootUri = rootFolders && rootFolders.length > 0 ? rootFolders[0].uri.toString() : null;

    return this.request('initialize', {
      processId: process.pid,
      rootUri,
      capabilities: {
        textDocument: {
          hover: { contentFormat: ['markdown', 'plaintext'] },
          completion: { completionItem: { snippetSupport: false } },
          definition: {},
          documentSymbol: {},
          formatting: {},
          inlayHint: {},
          publishDiagnostics: {},
        },
      },
      clientInfo: { name: 'vscode-isurus', version: '3.2.0' },
    }).then((result) => {
      this.initialized = true;
      this.notify('initialized', {});
      this.outputChannel.appendLine(
        `[isurus-lsp] Initialized (${(result && result.serverInfo && result.serverInfo.version) || 'unknown'})`
      );
      for (const doc of vscode.workspace.textDocuments) {
        if (doc.languageId === LANGUAGE_ID && doc.uri.scheme === 'file') {
          this.didOpen(doc);
        }
      }
    });
  }

  _send(payload) {
    if (!this.proc || !this.proc.stdin || !this.proc.stdin.writable) {
      return;
    }
    const body = Buffer.from(JSON.stringify(payload), 'utf8');
    const header = Buffer.from(`Content-Length: ${body.length}\r\n\r\n`, 'ascii');
    this.proc.stdin.write(Buffer.concat([header, body]));
  }

  request(method, params) {
    if (!this.proc) {
      return Promise.reject(new Error('isurus lsp is not running'));
    }
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this.pending.has(id)) {
          this.pending.delete(id);
          reject(new Error(`LSP request timed out: ${method}`));
        }
      }, 10000);
      this.pending.set(id, {
        resolve: (value) => {
          clearTimeout(timer);
          resolve(value);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        },
      });
      this._send({ jsonrpc: '2.0', id, method, params });
    });
  }

  notify(method, params) {
    this._send({ jsonrpc: '2.0', method, params });
  }

  _onData(chunk) {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    while (true) {
      const headerEnd = this.buffer.indexOf('\r\n\r\n');
      if (headerEnd === -1) {
        return;
      }
      const headerText = this.buffer.slice(0, headerEnd).toString('ascii');
      let contentLength = -1;
      for (const line of headerText.split('\r\n')) {
        const match = /^content-length:\s*(\d+)$/i.exec(line.trim());
        if (match) {
          contentLength = parseInt(match[1], 10);
          break;
        }
      }
      const bodyStart = headerEnd + 4;
      if (contentLength < 0) {
        // Skip malformed frame header
        this.buffer = this.buffer.slice(bodyStart);
        continue;
      }
      if (this.buffer.length < bodyStart + contentLength) {
        return;
      }
      const bodyBuf = this.buffer.slice(bodyStart, bodyStart + contentLength);
      this.buffer = this.buffer.slice(bodyStart + contentLength);
      let msg;
      try {
        msg = JSON.parse(bodyBuf.toString('utf8'));
      } catch (err) {
        this.outputChannel.appendLine(`[isurus-lsp] Invalid JSON message: ${err.message}`);
        continue;
      }
      this._handleMessage(msg);
    }
  }

  _handleMessage(msg) {
    if (msg.id !== undefined && this.pending.has(msg.id)) {
      const entry = this.pending.get(msg.id);
      this.pending.delete(msg.id);
      if (msg.error) {
        entry.reject(new Error(msg.error.message || `LSP error ${msg.error.code}`));
      } else {
        entry.resolve(msg.result);
      }
      return;
    }

    if (msg.method === 'textDocument/publishDiagnostics' && msg.params) {
      this._applyDiagnostics(msg.params);
    }
  }

  _applyDiagnostics(params) {
    if (!params.uri) {
      return;
    }
    const uri = vscode.Uri.parse(params.uri);
    const items = (params.diagnostics || []).map((d) => {
      const range = lspRangeToVscode(d.range);
      const sev =
        d.severity === 2
          ? vscode.DiagnosticSeverity.Warning
          : d.severity === 3
            ? vscode.DiagnosticSeverity.Information
            : d.severity === 4
              ? vscode.DiagnosticSeverity.Hint
              : vscode.DiagnosticSeverity.Error;
      const diag = new vscode.Diagnostic(range, d.message || '', sev);
      if (d.code !== undefined) {
        diag.code = d.code;
      }
      if (d.source) {
        diag.source = d.source;
      }
      return diag;
    });
    this.diagnostics.set(uri, items);
  }

  _rejectAll(err) {
    for (const entry of this.pending.values()) {
      entry.reject(err);
    }
    this.pending.clear();
  }

  didOpen(doc) {
    if (!this.initialized) {
      return;
    }
    this.notify('textDocument/didOpen', {
      textDocument: {
        uri: doc.uri.toString(),
        languageId: LANGUAGE_ID,
        version: doc.version,
        text: doc.getText(),
      },
    });
  }

  didChange(doc) {
    if (!this.initialized) {
      return;
    }
    this.notify('textDocument/didChange', {
      textDocument: {
        uri: doc.uri.toString(),
        version: doc.version,
      },
      contentChanges: [{ text: doc.getText() }],
    });
  }

  didClose(doc) {
    if (!this.initialized) {
      return;
    }
    this.notify('textDocument/didClose', {
      textDocument: { uri: doc.uri.toString() },
    });
    this.diagnostics.delete(doc.uri);
  }

  async stop() {
    this.disposed = true;
    const proc = this.proc;
    this.proc = null;
    this.initialized = false;
    if (!proc) {
      return;
    }
    try {
      await Promise.race([
        new Promise((resolve) => {
          const id = this.nextId++;
          const body = Buffer.from(
            JSON.stringify({ jsonrpc: '2.0', id, method: 'shutdown', params: null }),
            'utf8'
          );
          const header = Buffer.from(`Content-Length: ${body.length}\r\n\r\n`, 'ascii');
          proc.stdin.write(Buffer.concat([header, body]));
          setTimeout(resolve, 250);
        }),
        new Promise((resolve) => setTimeout(resolve, 500)),
      ]);
      const exitBody = Buffer.from(
        JSON.stringify({ jsonrpc: '2.0', method: 'exit', params: null }),
        'utf8'
      );
      const exitHeader = Buffer.from(`Content-Length: ${exitBody.length}\r\n\r\n`, 'ascii');
      proc.stdin.write(Buffer.concat([exitHeader, exitBody]));
    } catch (_) {
      // Ignore pipe errors during shutdown
    }
    try {
      proc.kill();
    } catch (_) {
      // Process may already have exited
    }
    this._rejectAll(new Error('isurus lsp stopped'));
  }
}

function lspRangeToVscode(r) {
  const s = (r && r.start) || { line: 0, character: 0 };
  const e = (r && r.end) || s;
  return new vscode.Range(
    new vscode.Position(s.line || 0, s.character || 0),
    new vscode.Position(e.line || 0, e.character || 0)
  );
}

function mapCompletionKind(lspKind) {
  // LSP CompletionItemKind -> VS Code CompletionItemKind (1-indexed -> 0-indexed)
  if (typeof lspKind === 'number' && lspKind >= 1) {
    return lspKind - 1;
  }
  return vscode.CompletionItemKind.Text;
}

function mapSymbolKind(lspKind) {
  // LSP SymbolKind -> VS Code SymbolKind (1-indexed -> 0-indexed)
  if (typeof lspKind === 'number' && lspKind >= 1) {
    return lspKind - 1;
  }
  return vscode.SymbolKind.Variable;
}

let activeClient = null;
let outputChannel = null;
let diagnostics = null;

function getConfig() {
  return vscode.workspace.getConfiguration('isurus');
}

async function restartClient() {
  if (activeClient) {
    await activeClient.stop();
    activeClient = null;
  }
  const cfg = getConfig();
  if (!cfg.get('lsp.enable', true)) {
    outputChannel.appendLine('[isurus-lsp] Disabled via isurus.lsp.enable');
    return;
  }
  if (!vscode.workspace.isTrusted) {
    outputChannel.appendLine('[isurus-lsp] Skipped in untrusted workspace.');
    return;
  }
  const binary = cfg.get('lsp.path', 'isurus') || 'isurus';
  const client = new IsurusLspClient(binary, outputChannel, diagnostics);
  activeClient = client;
  try {
    await client.start();
  } catch (err) {
    vscode.window.showWarningMessage(
      `Isurus LSP failed to start (${binary} lsp): ${err.message}. Set isurus.lsp.path in Settings.`
    );
  }
}

async function provideFormattingEdits(document) {
  if (!activeClient || !activeClient.initialized) {
    return [];
  }
  try {
    const edits = await activeClient.request('textDocument/formatting', {
      textDocument: { uri: document.uri.toString() },
      options: { tabSize: 4, insertSpaces: true },
    });
    if (!Array.isArray(edits)) {
      return [];
    }
    return edits.map((edit) =>
      vscode.TextEdit.replace(lspRangeToVscode(edit.range), edit.newText || '')
    );
  } catch (err) {
    outputChannel.appendLine(`[isurus-lsp] formatting failed: ${err.message}`);
    return [];
  }
}

function activate(context) {
  outputChannel = vscode.window.createOutputChannel('Isurus Language Server');
  diagnostics = vscode.languages.createDiagnosticCollection(LANGUAGE_ID);
  context.subscriptions.push(outputChannel, diagnostics);

  // Document lifecycle sync
  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument((doc) => {
      if (activeClient && doc.languageId === LANGUAGE_ID && doc.uri.scheme === 'file') {
        activeClient.didOpen(doc);
      }
    }),
    vscode.workspace.onDidChangeTextDocument((event) => {
      if (
        activeClient &&
        event.document.languageId === LANGUAGE_ID &&
        event.document.uri.scheme === 'file'
      ) {
        activeClient.didChange(event.document);
      }
    }),
    vscode.workspace.onDidCloseTextDocument((doc) => {
      if (activeClient && doc.languageId === LANGUAGE_ID && doc.uri.scheme === 'file') {
        activeClient.didClose(doc);
      }
    }),
    vscode.workspace.onWillSaveTextDocument((event) => {
      if (
        event.document.languageId === LANGUAGE_ID &&
        event.document.uri.scheme === 'file' &&
        getConfig().get('formatOnSave', false)
      ) {
        event.waitUntil(provideFormattingEdits(event.document));
      }
    }),
    vscode.workspace.onDidChangeConfiguration((event) => {
      if (
        event.affectsConfiguration('isurus.lsp.enable') ||
        event.affectsConfiguration('isurus.lsp.path')
      ) {
        restartClient();
      }
    })
  );

  // Hover provider
  context.subscriptions.push(
    vscode.languages.registerHoverProvider(SELECTOR, {
      async provideHover(document, position) {
        if (!activeClient || !activeClient.initialized) {
          return null;
        }
        try {
          const result = await activeClient.request('textDocument/hover', {
            textDocument: { uri: document.uri.toString() },
            position: { line: position.line, character: position.character },
          });
          if (!result || !result.contents) {
            return null;
          }
          const value =
            typeof result.contents === 'string' ? result.contents : result.contents.value || '';
          const md = new vscode.MarkdownString(value);
          return new vscode.Hover(md);
        } catch (_) {
          return null;
        }
      },
    })
  );

  // Completion provider
  context.subscriptions.push(
    vscode.languages.registerCompletionItemProvider(
      SELECTOR,
      {
        async provideCompletionItems(document, position) {
          if (!activeClient || !activeClient.initialized) {
            return [];
          }
          try {
            const result = await activeClient.request('textDocument/completion', {
              textDocument: { uri: document.uri.toString() },
              position: { line: position.line, character: position.character },
            });
            const list = Array.isArray(result)
              ? result
              : result && Array.isArray(result.items)
                ? result.items
                : [];
            return list.map((item) => {
              const ci = new vscode.CompletionItem(item.label, mapCompletionKind(item.kind));
              if (item.detail) {
                ci.detail = item.detail;
              }
              return ci;
            });
          } catch (_) {
            return [];
          }
        },
      },
      '.',
      ':'
    )
  );

  // Go to Definition provider
  context.subscriptions.push(
    vscode.languages.registerDefinitionProvider(SELECTOR, {
      async provideDefinition(document, position) {
        if (!activeClient || !activeClient.initialized) {
          return null;
        }
        try {
          const result = await activeClient.request('textDocument/definition', {
            textDocument: { uri: document.uri.toString() },
            position: { line: position.line, character: position.character },
          });
          if (!result || !result.uri || !result.range) {
            return null;
          }
          return new vscode.Location(vscode.Uri.parse(result.uri), lspRangeToVscode(result.range));
        } catch (_) {
          return null;
        }
      },
    })
  );

  // Document Symbol provider
  context.subscriptions.push(
    vscode.languages.registerDocumentSymbolProvider(SELECTOR, {
      async provideDocumentSymbols(document) {
        if (!activeClient || !activeClient.initialized) {
          return [];
        }
        try {
          const result = await activeClient.request('textDocument/documentSymbol', {
            textDocument: { uri: document.uri.toString() },
          });
          if (!Array.isArray(result)) {
            return [];
          }
          return result.map((sym) => {
            const loc = sym.location || { uri: document.uri.toString(), range: sym.range };
            return new vscode.SymbolInformation(
              sym.name,
              mapSymbolKind(sym.kind),
              sym.containerName || '',
              new vscode.Location(vscode.Uri.parse(loc.uri), lspRangeToVscode(loc.range))
            );
          });
        } catch (_) {
          return [];
        }
      },
    })
  );

  // Formatting provider
  context.subscriptions.push(
    vscode.languages.registerDocumentFormattingEditProvider(SELECTOR, {
      provideDocumentFormattingEdits(document) {
        return provideFormattingEdits(document);
      },
    })
  );

  // Inlay hints provider
  if (typeof vscode.languages.registerInlayHintsProvider === 'function') {
    context.subscriptions.push(
      vscode.languages.registerInlayHintsProvider(SELECTOR, {
        async provideInlayHints(document, range) {
          if (!activeClient || !activeClient.initialized) {
            return [];
          }
          try {
            const result = await activeClient.request('textDocument/inlayHint', {
              textDocument: { uri: document.uri.toString() },
              range: {
                start: { line: range.start.line, character: range.start.character },
                end: { line: range.end.line, character: range.end.character },
              },
            });
            if (!Array.isArray(result)) {
              return [];
            }
            return result.map((h) => {
              const pos = new vscode.Position(
                (h.position && h.position.line) || 0,
                (h.position && h.position.character) || 0
              );
              const label = typeof h.label === 'string' ? h.label : '';
              return new vscode.InlayHint(pos, label);
            });
          } catch (_) {
            return [];
          }
        },
      })
    );
  }

  // Commands
  context.subscriptions.push(
    vscode.commands.registerCommand('isurus.restartLsp', () => restartClient()),
    vscode.commands.registerCommand('isurus.formatDocument', async () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor || editor.document.languageId !== LANGUAGE_ID) {
        return;
      }
      const edits = await provideFormattingEdits(editor.document);
      if (edits.length > 0) {
        await editor.edit((builder) => {
          for (const edit of edits) {
            builder.replace(edit.range, edit.newText);
          }
        });
      }
    })
  );

  require('./dap').registerDapAndDx(context);
  restartClient();
}

async function deactivate() {
  if (activeClient) {
    await activeClient.stop();
    activeClient = null;
  }
}

module.exports = { activate, deactivate };
