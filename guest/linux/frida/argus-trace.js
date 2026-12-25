'use strict';

/*
 * ARGUS Linux guest Frida trace script
 * File:    guest/linux/frida/argus-trace.js
 * Version: 1.0.0
 * Schema:  argus.frida.event/1.0 + argus.frida.batch/1.0
 *
 * Requires Frida >= 17.0.0 (guest frida-server 17.x). The host generates the
 * script from guest/linux/frida/api-list.json and embeds its configuration
 * below, so the API list is never hardcoded in this file.
 *
 * Lifecycle:
 *   1. Host attaches to the sample PID while it is suspended after execve.
 *   2. Host loads this script; hooks are installed before the sample resumes.
 *   3. Script streams bounded `argus.frida.batch` messages and periodic
 *      `argus.frida.summary` messages via send().
 *   4. Host posts `{type:'argus.control', action:'dispose'}` before detaching;
 *      script flushes, detaches hooks, and sends a final summary.
 */

const ARGUS_CONFIG = /*__ARGUS_CONFIG__*/null;
const SCRIPT_VERSION = '1.0.0';
const SCHEMA_VERSION = '1.0';
const MAX_ERRORS = 50;

const DEFAULT_LIMITS = {
  max_records_per_api: 200,
  max_total_records: 5000,
  max_arg_length: 256,
  max_args: 8,
  flush_interval_ms: 250,
  max_buffered_records: 200,
  max_trace_bytes: 8388608,
};

const state = {
  configured: false,
  mode: 'detailed',
  limits: Object.assign({}, DEFAULT_LIMITS),
  apiDefs: [],
  statsByApi: new Map(),
  hookHandles: new Map(),
  pendingByModule: new Map(),
  buffer: [],
  totalCalls: 0,
  totalRecorded: 0,
  droppedRecords: 0,
  errors: [],
  flushTimer: null,
  moduleObserver: null,
  startedAtMs: 0,
  finalized: false,
};

function nowMs() {
  const value = Date.now();
  return Number.isFinite(value) ? value : 0;
}

function clampInt(value, fallback, min, max) {
  const n = typeof value === 'number' && Number.isFinite(value) ? Math.floor(value) : fallback;
  if (n < min) return min;
  if (n > max) return max;
  return n;
}

function recordError(message) {
  try {
    const text = String(message).slice(0, 512);
    if (state.errors.length >= MAX_ERRORS) {
      state.errors[MAX_ERRORS - 1] = '...further errors truncated';
      return;
    }
    state.errors.push(text);
  } catch (_e) {
    // Never throw from error recording.
  }
}

function truncateString(value, maxLen) {
  const text = String(value);
  if (text.length <= maxLen) return text;
  return text.slice(0, Math.max(0, maxLen - 3)) + '...';
}

function readCStringSafe(pointer, maxLen) {
  if (pointer === null || pointer === undefined) return null;
  try {
    if (pointer.isNull && pointer.isNull()) return null;
    const range = Process.findRangeByAddress(pointer);
    if (!range) return null;
    const available = range.base.add(range.size).sub(pointer).toInt32();
    const limit = Math.min(Math.max(1, maxLen + 1), available);
    if (limit <= 0) return null;
    const raw = pointer.readByteArray(limit);
    if (raw === null) return null;
    const bytes = new Uint8Array(raw);
    let end = bytes.length;
    for (let i = 0; i < bytes.length; i++) {
      if (bytes[i] === 0) {
        end = i;
        break;
      }
    }
    let text = '';
    for (let i = 0; i < end; i++) {
      const byte = bytes[i];
      text += byte >= 0x20 && byte < 0x7f ? String.fromCharCode(byte) : '?';
    }
    return truncateString(text, maxLen);
  } catch (_e) {
    return null;
  }
}

function formatArg(value, maxLen, argType) {
  try {
    const kind = String(argType || '').toLowerCase();
    if (kind === 'cstring' || kind === 'string' || kind === 'path') {
      const text = readCStringSafe(value, maxLen);
      return text === null ? '<unreadable string>' : truncateString(text, maxLen);
    }
    if (kind === 'int' || kind === 'int32') {
      return String(value.toInt32());
    }
    if (kind === 'uint' || kind === 'uint32') {
      return String(value.toUInt32());
    }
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
      if (typeof value.toString === 'function') {
        return truncateString(value.toString(), maxLen);
      }
      return '<object>';
    }
    return truncateString(String(value), maxLen);
  } catch (_e) {
    return '<unreadable>';
  }
}

function formatArgs(apiDef, args) {
  const result = [];
  const maxArgs = state.limits.max_args;
  const maxLen = state.limits.max_arg_length;
  const argTypes = Array.isArray(apiDef.arg_types) ? apiDef.arg_types : [];
  // Frida's InvocationArguments object throws on `.length` in some builds;
  // the API definition already declares the exact argument count.
  const count = Math.min(argTypes.length, maxArgs);
  for (let i = 0; i < count; i++) {
    let value = null;
    try {
      value = args[i];
    } catch (_e) {
      value = null;
    }
    result.push(formatArg(value, maxLen, argTypes[i] || 'pointer'));
  }
  return result;
}

function formatRetval(retval, maxLen) {
  try {
    if (retval === null || retval === undefined) return null;
    return truncateString(retval.toString(), maxLen);
  } catch (_e) {
    return null;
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
    recordError('send batch failed: ' + e);
    state.droppedRecords += records.length;
  }
  return records.length;
}

function buildSummary(final) {
  return {
    type: 'argus.frida.summary',
    schema_version: SCHEMA_VERSION,
    script_version: SCRIPT_VERSION,
    final: final === true,
    frida_version: typeof Frida !== 'undefined' ? Frida.version : 'unknown',
    platform: Process.platform,
    arch: Process.arch,
    pid: Process.id,
    mode: state.mode,
    started_at_ms: state.startedAtMs,
    elapsed_ms: state.startedAtMs ? (nowMs() - state.startedAtMs) : 0,
    total_calls: state.totalCalls,
    total_recorded: state.totalRecorded,
    dropped_records: state.droppedRecords,
    buffered_records: state.buffer.length,
    hooks_attached: Array.from(state.statsByApi.values()).filter((s) => s.hooked).length,
    errors: state.errors.slice(0),
  };
}

function sendSummary(final) {
  try {
    send(buildSummary(final));
  } catch (e) {
    recordError('send summary failed: ' + e);
  }
}

function pushRecord(apiDef, args, returnValue, durationMs) {
  if (state.mode !== 'detailed') return;
  const stat = state.statsByApi.get(apiDef.id);
  if (!stat) return;
  if (stat.recorded >= state.limits.max_records_per_api
      || state.totalRecorded >= state.limits.max_total_records) {
    stat.dropped += 1;
    state.droppedRecords += 1;
    return;
  }
  const record = {
    api: apiDef.symbol,
    module: apiDef.module || null,
    timestamp_ms: nowMs(),
    thread_id: typeof Process.getCurrentThreadId === 'function' ? Process.getCurrentThreadId() : null,
    pid: Process.id,
    args: args,
    return_value: returnValue === undefined ? null : returnValue,
    duration_ms: durationMs === undefined ? null : durationMs,
    truncated: false,
  };
  state.totalRecorded += 1;
  stat.recorded += 1;
  state.buffer.push(record);
  if (state.buffer.length >= state.limits.max_buffered_records) {
    flushBuffer();
  }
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
    // Try getExportByName below.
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
    recordError('Module.findGlobalExportByName unavailable; Frida >= 17 required');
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
      const stat = state.statsByApi.get(apiDef.id);
      if (stat) stat.calls += 1;
      state.totalCalls += 1;
      this.argusArgs = formatArgs(apiDef, args);
      this.argusStartedAt = nowMs();
      if (state.mode !== 'detailed') return;
      if (recordOnEnter) {
        pushRecord(apiDef, this.argusArgs, null, null);
        this.argusRecorded = true;
      } else {
        this.argusRecorded = false;
      }
    },
    onLeave(retval) {
      if (state.mode !== 'detailed' || this.argusRecorded) return;
      const ret = formatRetval(retval, state.limits.max_arg_length);
      const duration = Math.max(0, nowMs() - this.argusStartedAt);
      pushRecord(apiDef, this.argusArgs || [], ret, duration);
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
      return false;
    }
    stat.hook_error = 'export not found: ' + (apiDef.module ? apiDef.module + '!' : '') + apiDef.symbol;
    return false;
  }
  try {
    attachHook(apiDef, resolved.target);
    stat.hooked = true;
    return true;
  } catch (e) {
    stat.hook_error = 'Interceptor.attach failed: ' + e;
    recordError(apiDef.id + ': ' + stat.hook_error);
    return false;
  }
}

function attachModuleObserver() {
  if (typeof Process.attachModuleObserver !== 'function') return false;
  try {
    state.moduleObserver = Process.attachModuleObserver({
      onAdded(module) {
        try {
          const name = String(module.name || '').toLowerCase();
          const pending = state.pendingByModule.get(name);
          if (!pending) return;
          state.pendingByModule.delete(name);
          for (let i = 0; i < pending.length; i++) tryHookApi(pending[i], module);
        } catch (e) {
          recordError('module observer failed: ' + e);
        }
      },
      onRemoved(_module) {},
    });
    return true;
  } catch (e) {
    recordError('attachModuleObserver failed: ' + e);
    return false;
  }
}

function dispose() {
  if (state.finalized) {
    sendSummary(true);
    return;
  }
  state.finalized = true;
  for (const handle of state.hookHandles.values()) {
    try {
      if (handle && typeof handle.detach === 'function') handle.detach();
    } catch (e) {
      recordError('hook detach failed: ' + e);
    }
  }
  state.hookHandles.clear();
  if (state.moduleObserver && typeof state.moduleObserver.detach === 'function') {
    try { state.moduleObserver.detach(); } catch (_e) {}
  }
  if (state.flushTimer !== null) {
    clearInterval(state.flushTimer);
    state.flushTimer = null;
  }
  flushBuffer();
  sendSummary(true);
}

function configure() {
  if (!ARGUS_CONFIG || typeof ARGUS_CONFIG !== 'object' || !Array.isArray(ARGUS_CONFIG.apis)) {
    recordError('missing or invalid embedded config');
    sendSummary(true);
    return;
  }
  const limits = ARGUS_CONFIG.limits && typeof ARGUS_CONFIG.limits === 'object' ? ARGUS_CONFIG.limits : {};
  state.limits = {
    max_records_per_api: clampInt(limits.max_records_per_api, DEFAULT_LIMITS.max_records_per_api, 0, 10000),
    max_total_records: clampInt(limits.max_total_records, DEFAULT_LIMITS.max_total_records, 0, 200000),
    max_arg_length: clampInt(limits.max_arg_length, DEFAULT_LIMITS.max_arg_length, 16, 1024),
    max_args: clampInt(limits.max_args, DEFAULT_LIMITS.max_args, 1, 32),
    flush_interval_ms: clampInt(limits.flush_interval_ms, DEFAULT_LIMITS.flush_interval_ms, 50, 10000),
    max_buffered_records: clampInt(limits.max_buffered_records, DEFAULT_LIMITS.max_buffered_records, 10, 2000),
    max_trace_bytes: clampInt(limits.max_trace_bytes, DEFAULT_LIMITS.max_trace_bytes, 1024, 134217728),
  };
  state.mode = ARGUS_CONFIG.mode === 'summary' ? 'summary' : 'detailed';
  const seen = new Set();
  for (let i = 0; i < ARGUS_CONFIG.apis.length && state.apiDefs.length < 512; i++) {
    const raw = ARGUS_CONFIG.apis[i];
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
      record_on_enter: raw.record_on_enter === true,
      arg_types: Array.isArray(raw.arg_types) ? raw.arg_types.map(String).slice(0, 32) : [],
    };
    seen.add(id);
    state.apiDefs.push(apiDef);
    state.statsByApi.set(id, {
      id: id,
      symbol: symbol,
      module: moduleName,
      calls: 0,
      recorded: 0,
      dropped: 0,
      hooked: false,
      hook_error: null,
    });
  }
  state.startedAtMs = nowMs();
  state.configured = true;
  attachModuleObserver();
  for (let i = 0; i < state.apiDefs.length; i++) {
    tryHookApi(state.apiDefs[i], null);
  }
  state.flushTimer = setInterval(function () {
    const flushed = flushBuffer();
    if (flushed > 0) sendSummary(false);
  }, state.limits.flush_interval_ms);
  send({
    type: 'argus.frida.ready',
    schema_version: SCHEMA_VERSION,
    script_version: SCRIPT_VERSION,
    mode: state.mode,
    hooks_attached: Array.from(state.statsByApi.values()).filter((s) => s.hooked).length,
  });
  sendSummary(false);
}

if (typeof recv === 'function') {
  recv('argus.control', function (message) {
    try {
      const action = message && message.action ? String(message.action) : '';
      if (action === 'dispose') {
        dispose();
      } else if (action === 'flush') {
        flushBuffer();
        sendSummary(false);
      }
    } catch (e) {
      recordError('control failed: ' + e);
      sendSummary(true);
    }
  });
}

try {
  configure();
} catch (e) {
  recordError('configure failed: ' + e);
  sendSummary(true);
}
