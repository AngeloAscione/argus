'use strict';

/*
 * ARGUS guest Frida trace script
 * File:    guest/windows/frida/argus-trace.js
 * Version: 1.0.0
 * Schema:  argus.frida.event/1.0 + argus.frida.batch/1.0
 *
 * Compatibility:
 *   - Requires Frida >= 17.0.0 (frida-server 17.x, host frida bindings 17.x).
 *   - Uses the modern Frida 17 Module API only:
 *       Module.findGlobalExportByName() and module.findExportByName() on a
 *       Module obtained from Process.enumerateModules() / Process.getModuleByName().
 *     It never uses removed legacy static Module lookup helpers and never
 *     relies on Python.
 *   - Module observer (Process.attachModuleObserver) is feature-detected so
 *     modules loaded after start are hooked when supported.
 *
 * Contract with the host collector (M2/M5):
 *   1. Host attaches to the sample PID while it is still suspended.
 *   2. Host loads this script and calls:
 *        script.exports_sync.init(<contents of api-list.json>)
 *   3. Host writes the launcher resume flag (sample starts running).
 *   4. Script sends batched records via send():
 *        { type: "argus.frida.batch", schema_version, script_version, records: [...] }
 *   5. Before detaching the host calls:
 *        script.exports_sync.flush()
 *        script.exports_sync.summary()
 *      The summary is the authoritative call-count/truncation report.
 *
 * Output is bounded at three levels: per-API sampled records, total sampled
 * records, and buffered records flushed to the host. Call counts continue to
 * increment after sampling stops, and truncation is reported in summary().
 */

const SCRIPT_VERSION = '1.0.0';
const SCHEMA_VERSION = '1.0';
const MAX_ERRORS = 50;
const MAX_API_DEFS = 512;

const DEFAULT_LIMITS = {
  max_records_per_api: 200,
  max_total_records: 5000,
  max_arg_length: 256,
  max_args: 8,
  flush_interval_ms: 1000,
  max_buffered_records: 200,
};

const state = {
  configured: false,
  limits: Object.assign({}, DEFAULT_LIMITS),
  apiDefs: [],
  statsByApi: new Map(),
  pendingByModule: new Map(),
  hookHandles: new Map(),
  buffer: [],
  totalCalls: 0,
  totalRecorded: 0,
  droppedRecords: 0,
  errors: [],
  flushTimer: null,
  moduleObserver: null,
  observerAttached: false,
  startedAtMs: 0,
};

function nowMs() {
  return Date.now();
}

function clampInt(value, fallback, min, max) {
  const n = typeof value === 'number' && Number.isFinite(value) ? Math.floor(value) : fallback;
  if (n < min) return min;
  if (n > max) return max;
  return n;
}

function recordError(message) {
  try {
    const text = String(message);
    if (state.errors.length >= MAX_ERRORS) {
      state.errors[MAX_ERRORS - 1] = '...further errors truncated';
      return;
    }
    state.errors.push(text.slice(0, 512));
  } catch (_e) {
    // Never throw from error recording.
  }
}

function truncateString(text, maxLen) {
  const str = String(text);
  if (str.length <= maxLen) return str;
  return str.slice(0, Math.max(0, maxLen - 3)) + '...';
}

function formatArg(value, maxLen) {
  try {
    if (value === null || value === undefined) return String(value);
    const type = typeof value;
    if (type === 'string') return truncateString(value, maxLen);
    if (type === 'number' || type === 'boolean' || type === 'bigint') {
      return truncateString(String(value), maxLen);
    }
    if (typeof NativePointer !== 'undefined' && value instanceof NativePointer) {
      return truncateString(value.toString(), maxLen);
    }
    if (value && typeof value === 'object') {
      if (value.constructor && value.constructor.name === 'NativePointer' &&
          typeof value.toString === 'function') {
        return truncateString(value.toString(), maxLen);
      }
      if (typeof ArrayBuffer !== 'undefined' && value instanceof ArrayBuffer) {
        return '<arraybuffer:' + value.byteLength + '>';
      }
      if (ArrayBuffer.isView && ArrayBuffer.isView(value)) {
        return '<view:' + value.constructor.name + ':' + value.byteLength + '>';
      }
      return '<object>';
    }
    return truncateString(String(value), maxLen);
  } catch (e) {
    return '<unformattable>';
  }
}

function formatArgs(args) {
  const out = [];
  const count = Math.min(args.length, state.limits.max_args);
  for (let i = 0; i < count; i++) {
    out.push(formatArg(args[i], state.limits.max_arg_length));
  }
  if (args.length > count) {
    out.push('...+' + (args.length - count) + ' more');
  }
  return out;
}

function formatRetval(apiDef, retval) {
  const returnType = apiDef.return_type || 'ptr';
  try {
    if (returnType === 'void') return null;
    if (returnType === 'int32') return String(retval.toInt32());
    if (returnType === 'bool') return String(retval.toInt32() !== 0);
    return truncateString(retval.toString(), state.limits.max_arg_length);
  } catch (_e) {
    return '<unformattable>';
  }
}

function bumpCallCount(apiDef) {
  state.totalCalls += 1;
  const stat = state.statsByApi.get(apiDef.id);
  if (stat) stat.calls += 1;
}

function pushRecord(apiDef, formattedArgs, formattedRetval) {
  const stat = state.statsByApi.get(apiDef.id);
  if (!stat) return;
  if (state.totalRecorded >= state.limits.max_total_records ||
      stat.recorded >= state.limits.max_records_per_api) {
    state.droppedRecords += 1;
    stat.dropped += 1;
    return;
  }
  const record = {
    type: 'argus.frida.event',
    schema_version: SCHEMA_VERSION,
    script_version: SCRIPT_VERSION,
    api_id: apiDef.id,
    module: apiDef.module || null,
    symbol: apiDef.symbol,
    category: apiDef.category || 'uncategorized',
    ts_ms: nowMs(),
    thread_id: Process.getCurrentThreadId(),
    args: formattedArgs,
    retval: formattedRetval,
  };
  state.totalRecorded += 1;
  stat.recorded += 1;
  state.buffer.push(record);
  if (state.buffer.length >= state.limits.max_buffered_records) {
    flushBuffer();
  }
}

function flushBuffer() {
  if (state.buffer.length === 0) return 0;
  const records = state.buffer;
  state.buffer = [];
  try {
    send({
      type: 'argus.frida.batch',
      schema_version: SCHEMA_VERSION,
      script_version: SCRIPT_VERSION,
      sent_at_ms: nowMs(),
      records: records,
    });
  } catch (e) {
    recordError('send failed: ' + e);
    state.droppedRecords += records.length;
  }
  return records.length;
}

function getModuleByName(moduleName) {
  const wanted = String(moduleName).toLowerCase();
  try {
    const found = Process.enumerateModules();
    for (let i = 0; i < found.length; i++) {
      if (found[i].name.toLowerCase() === wanted) return found[i];
    }
  } catch (e) {
    recordError('enumerateModules failed: ' + e);
  }
  return null;
}

function findInstanceExport(moduleInstance, symbol) {
  try {
    const direct = moduleInstance.findExportByName(symbol);
    if (direct !== null && direct !== undefined) return direct;
  } catch (_e) {
    // Fall through to getExportByName below.
  }
  try {
    return moduleInstance.getExportByName(symbol);
  } catch (_e) {
    return null;
  }
}

function resolveTarget(apiDef, moduleInstance) {
  if (apiDef.module) {
    const mod = moduleInstance || getModuleByName(apiDef.module);
    if (!mod) return { target: null, moduleLoaded: false };
    return { target: findInstanceExport(mod, apiDef.symbol), moduleLoaded: true };
  }
  if (typeof Module.findGlobalExportByName !== 'function') {
    recordError('Module.findGlobalExportByName is unavailable; Frida >= 17 is required');
    return { target: null, moduleLoaded: true };
  }
  let target = null;
  try {
    target = Module.findGlobalExportByName(apiDef.symbol);
  } catch (_e) {
    target = null;
  }
  return { target: target, moduleLoaded: true };
}

function attachHook(apiDef, target) {
  if (state.hookHandles.has(apiDef.id)) return true;
  const recordOnEnter = apiDef.record_on_enter === true;
  const handle = Interceptor.attach(target, {
    onEnter(args) {
      bumpCallCount(apiDef);
      if (recordOnEnter) {
        this.argusArgs = formatArgs(args);
        this.argusRecordHere = true;
        pushRecord(apiDef, this.argusArgs, null);
      } else {
        this.argusArgs = formatArgs(args);
        this.argusRecordHere = false;
      }
    },
    onLeave(retval) {
      if (this.argusRecordHere) return;
      pushRecord(apiDef, this.argusArgs || [], formatRetval(apiDef, retval));
    },
  });
  state.hookHandles.set(apiDef.id, handle);
  return true;
}

function markPending(apiDef) {
  const key = String(apiDef.module).toLowerCase();
  let list = state.pendingByModule.get(key);
  if (!list) {
    list = [];
    state.pendingByModule.set(key, list);
  }
  if (list.indexOf(apiDef) === -1) list.push(apiDef);
}

function tryHookApi(apiDef, moduleInstance) {
  const stat = state.statsByApi.get(apiDef.id);
  if (!stat || stat.hooked) return true;
  const resolved = resolveTarget(apiDef, moduleInstance);
  if (resolved.target === null || resolved.target === undefined) {
    if (!resolved.moduleLoaded && apiDef.module) {
      markPending(apiDef);
      stat.pending = true;
      return false;
    }
    stat.hook_error = 'export not found: ' +
      (apiDef.module ? apiDef.module + '!' : '') + apiDef.symbol;
    recordError(stat.hook_error);
    return false;
  }
  try {
    attachHook(apiDef, resolved.target);
    stat.hooked = true;
    stat.pending = false;
    delete stat.hook_error;
    return true;
  } catch (e) {
    stat.hook_error = 'Interceptor.attach failed: ' + e;
    recordError(apiDef.id + ': ' + stat.hook_error);
    return false;
  }
}

function onModuleAdded(module) {
  try {
    const name = String(module.name || '').toLowerCase();
    const pending = state.pendingByModule.get(name);
    if (!pending) return;
    state.pendingByModule.delete(name);
    for (let i = 0; i < pending.length; i++) {
      tryHookApi(pending[i], module);
    }
  } catch (e) {
    recordError('module observer onAdded failed: ' + e);
  }
}

function attachModuleObserver() {
  if (typeof Process.attachModuleObserver !== 'function') return false;
  try {
    state.moduleObserver = Process.attachModuleObserver({
      onAdded(module) {
        onModuleAdded(module);
      },
      onRemoved(_module) {
        // Nothing to detach: process is exiting or module is unloading.
      },
    });
    state.observerAttached = true;
    return true;
  } catch (e) {
    recordError('attachModuleObserver failed: ' + e);
    return false;
  }
}

function buildSummary() {
  const apis = [];
  const stats = Array.from(state.statsByApi.values());
  for (let i = 0; i < stats.length; i++) {
    const s = stats[i];
    apis.push({
      api_id: s.api_id,
      module: s.module,
      symbol: s.symbol,
      category: s.category,
      hooked: s.hooked,
      pending: s.pending,
      calls: s.calls,
      recorded: s.recorded,
      dropped: s.dropped,
      hook_error: s.hook_error || null,
    });
  }
  return {
    type: 'argus.frida.summary',
    schema_version: SCHEMA_VERSION,
    script_version: SCRIPT_VERSION,
    frida_version: typeof Frida !== 'undefined' ? Frida.version : 'unknown',
    platform: Process.platform,
    arch: Process.arch,
    pid: Process.id,
    configured: state.configured,
    limits: state.limits,
    started_at_ms: state.startedAtMs,
    elapsed_ms: state.startedAtMs ? (nowMs() - state.startedAtMs) : 0,
    total_calls: state.totalCalls,
    total_recorded: state.totalRecorded,
    dropped_records: state.droppedRecords,
    buffered_records: state.buffer.length,
    hooks_attached: Array.from(state.statsByApi.values()).filter((s) => s.hooked).length,
    module_observer: state.observerAttached,
    pending_modules: Array.from(state.pendingByModule.keys()),
    apis: apis,
    errors: state.errors,
  };
}

function configure(config) {
  if (state.configured) {
    return { ok: false, error: 'already configured', summary: buildSummary() };
  }
  if (!config || typeof config !== 'object' || !Array.isArray(config.apis)) {
    return { ok: false, error: 'invalid config: expected {apis: [...]}' };
  }

  const limits = config.limits && typeof config.limits === 'object' ? config.limits : {};
  state.limits = {
    max_records_per_api: clampInt(limits.max_records_per_api, DEFAULT_LIMITS.max_records_per_api, 0, 10000),
    max_total_records: clampInt(limits.max_total_records, DEFAULT_LIMITS.max_total_records, 0, 200000),
    max_arg_length: clampInt(limits.max_arg_length, DEFAULT_LIMITS.max_arg_length, 16, 1024),
    max_args: clampInt(limits.max_args, DEFAULT_LIMITS.max_args, 1, 32),
    flush_interval_ms: clampInt(limits.flush_interval_ms, DEFAULT_LIMITS.flush_interval_ms, 100, 10000),
    max_buffered_records: clampInt(limits.max_buffered_records, DEFAULT_LIMITS.max_buffered_records, 10, 2000),
  };

  const seen = new Set();
  for (let i = 0; i < config.apis.length && state.apiDefs.length < MAX_API_DEFS; i++) {
    const raw = config.apis[i];
    if (!raw || typeof raw !== 'object') continue;
    const id = typeof raw.id === 'string' ? raw.id.trim() : '';
    const symbol = typeof raw.symbol === 'string' ? raw.symbol.trim() : '';
    if (!id || !symbol || seen.has(id)) continue;
    const moduleName = typeof raw.module === 'string' && raw.module.trim() !== ''
      ? raw.module.trim()
      : null;
    const apiDef = {
      id: id,
      module: moduleName,
      symbol: symbol,
      category: typeof raw.category === 'string' ? raw.category : 'uncategorized',
      return_type: typeof raw.return_type === 'string' ? raw.return_type : 'ptr',
      record_on_enter: raw.record_on_enter === true,
    };
    seen.add(id);
    state.apiDefs.push(apiDef);
    state.statsByApi.set(id, {
      api_id: id,
      module: moduleName,
      symbol: symbol,
      category: apiDef.category,
      hooked: false,
      pending: false,
      calls: 0,
      recorded: 0,
      dropped: 0,
      hook_error: null,
    });
  }

  if (state.apiDefs.length === 0) {
    return { ok: false, error: 'config contained no valid API definitions' };
  }

  state.startedAtMs = nowMs();
  state.configured = true;
  attachModuleObserver();
  for (let i = 0; i < state.apiDefs.length; i++) {
    tryHookApi(state.apiDefs[i], null);
  }
  state.flushTimer = setInterval(flushBuffer, state.limits.flush_interval_ms);

  const summary = buildSummary();
  return {
    ok: true,
    script_version: SCRIPT_VERSION,
    schema_version: SCHEMA_VERSION,
    frida_version: summary.frida_version,
    apis_configured: state.apiDefs.length,
    hooks_attached: summary.hooks_attached,
    pending_modules: summary.pending_modules,
    module_observer: summary.module_observer,
  };
}

function dispose() {
  let detached = 0;
  for (const handle of state.hookHandles.values()) {
    try {
      if (handle && typeof handle.detach === 'function') handle.detach();
      detached += 1;
    } catch (e) {
      recordError('detach failed: ' + e);
    }
  }
  state.hookHandles.clear();
  if (state.moduleObserver && typeof state.moduleObserver.detach === 'function') {
    try {
      state.moduleObserver.detach();
    } catch (e) {
      recordError('module observer detach failed: ' + e);
    }
  }
  if (state.flushTimer !== null) {
    clearInterval(state.flushTimer);
    state.flushTimer = null;
  }
  flushBuffer();
  return { detached_hooks: detached, summary: buildSummary() };
}

rpc.exports = {
  init(config) {
    try {
      return configure(config);
    } catch (e) {
      recordError('init failed: ' + e);
      return { ok: false, error: String(e) };
    }
  },
  flush() {
    try {
      return {
        flushed: flushBuffer(),
        buffered: state.buffer.length,
        total_recorded: state.totalRecorded,
        dropped_records: state.droppedRecords,
      };
    } catch (e) {
      recordError('flush failed: ' + e);
      return { flushed: 0, error: String(e) };
    }
  },
  summary() {
    try {
      return buildSummary();
    } catch (e) {
      return { error: String(e) };
    }
  },
  dispose() {
    try {
      return dispose();
    } catch (e) {
      return { error: String(e) };
    }
  },
};
