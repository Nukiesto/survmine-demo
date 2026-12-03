/**
 * SurvMine WebGL WASM worker (SMWW/SMWR protocol).
 *
 * Runs inside a dedicated Web Worker and is the only place a browser build may execute wasmi.
 * The script has two modes:
 *
 *   worker mode  - loaded by `new Worker(url)`; installs `self.onmessage` synchronously and
 *                  answers the handshake with `ready` or `unavailable`;
 *   module mode  - `require()`d by the Node tests; exports the codec without touching any
 *                  browser global.
 *
 * Wire format (little-endian, identical to WebGlWasmWorkerProtocol.cs):
 *
 *   request   "SMWW" u16 version=3 u8 op u8 flags=0 u32 requestId u32 payloadLen u32 reserved=0 payload
 *   response  "SMWR" u16 version=3 u8 op u8 flags=0 u32 requestId u32 payloadLen u32 reserved=0
 *             payload = u16 status u32 bodyLen body
 *
 * Operations (WebGlWasmWorkerOp, permanent values):
 *
 *   1 Validate        payload [u32 moduleLength][module][budget 56]        body: none
 *   2 Create          payload [u32 moduleLength][module][budget][u32 catalogLength][catalog]
 *   3 WorldGenCall    payload [u32 instanceHandle][context 32][u32 snapshotLength][snapshot][u32 capacity]
 *   4 BlockBreakCall  payload [u32 instanceHandle][context 24][u32 dropsCapacity]
 *   5 Destroy         payload [u32 instanceHandle]
 *   6 Logs            payload [u32 instanceHandle]
 *   7 UseCall         payload [u32 instanceHandle][context 32][u32 capacity]
 *
 * Every call-shaped operation (2..7) answers with WebGlWasmWorkerCallBody:
 *
 *   0   u64 fuel          28  message[messageLength]
 *   8   u32 payloadLength      payload[payloadLength]
 *   12  u32 logCount           logCount * [u8 level][u16 0][u32 length][message]
 *   16  u32 droppedLogs        tail (Create only): [u32 instanceHandle][u32 snapshotVersion]
 *   20  u32 messageLength                          [u32 features][u8 hasWorldGen][u8 hasBlockBreak][u8 hasUse][u8 0]
 *   24  u32 requiredCapacity (guest calls on BufferTooSmall; otherwise 0)
 *
 * The encoder is validated by re-reading the bytes it just produced with the same decoder the
 * response path uses, so a malformed body can never reach the host.
 *
 * Fail-closed rules enforced here, not in C#:
 *   - a request that cannot be decoded is dropped (there is no request id to answer to);
 *   - a missing wasmi runtime is answered with HostUnavailable, never `Ok`;
 *   - a runtime that throws is answered with its native status when it has one, else Panic;
 *   - `ready` is announced only after a real runtime has been resolved, its ABI version checked
 *     and every one of the 16 `sm_host_*` entry points proven callable;
 *   - a worker-side instance handle is never reused; a call for a destroyed or unknown handle is
 *     answered with InvalidHandle without touching native code;
 *   - a native call that reports more output than the caller's buffer is a protocol violation and
 *     is answered with Panic, never truncated into a partial payload.
 *
 * Runtime resolution is asynchronous by construction. The emscripten artifact this project builds
 * is MODULARIZE'd (`-sMODULARIZE=1`): it defines a factory on the worker global, not a global
 * `Module` object, and the factory returns a promise for the module. `installWorker` therefore
 * installs `onmessage` first, buffers requests while the factory is starting, and only then
 * announces `ready` and serves them in arrival order. A classic (non-MODULARIZE) artifact that
 * exposes an already-built `Module` is accepted too.
 *
 * Artifact naming is not assumed: the build script emits `survmine_wasm_host_webgl.js`, while some
 * staging builds emit `survmine_wasm_host_runtime.js`, so both names are tried (and the list is
 * configurable). The MODULARIZE export name is not assumed either: `SurvMineWasmHostModule` (the
 * build script's `-sEXPORT_NAME`) and `SurvMineWasmHost` (the worker-harness link) are both
 * accepted, as is a classic `Module`.
 *
 * Native marshalling uses the frozen C ABI v1 (`Tools/WasmHost/webgl/abi-surface.json`). Instance
 * handles are `u64` and are therefore passed as BigInt, which requires an artifact linked with
 * `-sWASM_BIGINT` (the emscripten default since 3.1.35). An artifact built without it fails the
 * bind probe instead of being half-used.
 */

(function (factory) {
    var api = factory();

    if (typeof module === "object" && module && module.exports) {
        module.exports = api;
    }

    if (typeof globalThis !== "undefined") {
        globalThis.SurvMineWasmWorker = api;
    }

    if (typeof importScripts === "function" && typeof self !== "undefined" && typeof self.postMessage === "function") {
        api.installWorker(self);
    }
})(function () {
    "use strict";

    var REQUEST_MAGIC = [0x53, 0x4D, 0x57, 0x57]; // "SMWW"
    var RESPONSE_MAGIC = [0x53, 0x4D, 0x57, 0x52]; // "SMWR"
    // Hard cut: v3 assigns the call body's former reserved word to requiredCapacity.
    var VERSION = 4;

    /**
     * Native host ABI version (`SM_ABI_VERSION`, 16 exports, unchanged by item-use). This is NOT the wire
     * version: the budget's `abiVersion`, every call context's `abiVersion` and the runtime handshake all
     * speak this number. Keeping it separate is what stops a wire bump from silently rejecting every budget
     * or context — the two values happened to both be 1 until item-use, which is exactly the kind of
     * coincidence that hides a conflation.
     */
    var ABI_VERSION = 1;
    var HEADER_BYTES = 20;
    var RESPONSE_PAYLOAD_HEADER_BYTES = 6;
    var BUDGET_BYTES = 56;

    var MAX_MODULE_BYTES = 16 * 1024 * 1024;
    var MAX_DETAIL_BYTES = 4096;

    /** Legacy ceiling for one Validate envelope; its fixtures pin this exact value. */
    var MAX_ENVELOPE_BYTES = HEADER_BYTES + 4 + MAX_MODULE_BYTES + BUDGET_BYTES;

    var WORLDGEN_CONTEXT_BYTES = 32;
    var BLOCK_BREAK_CONTEXT_BYTES = 24;
    var USE_CONTEXT_BYTES = 32;
    /**
     * Guest output ceiling for one UseCall: one SMGO v1 envelope with the maximum record count
     * (16 header + 32 records * 24 bytes). Tag-specific, far below MAX_PAYLOAD_BYTES.
     */
    var MAX_USE_OUTPUT_BYTES = 16 + 32 * 24;
    var MAX_AI_INPUT_BYTES = 344;
    var MAX_AI_OUTPUT_BYTES = 62;
    /** Highest held-stack count a use context may carry (SM_USE_MAX_HELD_COUNT, the full u16 range). */
    var MAX_USE_HELD_COUNT = 65535;
    /** Highest `count` of one ItemDrop record (SM_USE_MAX_DROP_COUNT). */
    var MAX_USE_DROP_COUNT = 64;
    var MAX_CATALOG_BYTES = 4 * 1024 * 1024;
    var MAX_SNAPSHOT_BYTES = 16 * 1024 * 1024;
    var MAX_PAYLOAD_BYTES = 16 * 1024 * 1024;

    var CALL_BODY_HEADER_BYTES = 28;
    var CREATE_TAIL_BYTES = 16;
    var MAX_LOG_ENTRIES_PER_RESPONSE = 256;
    var MAX_LOG_MESSAGE_BYTES = 4096;
    var MAX_LOG_BLOCK_BYTES = MAX_LOG_ENTRIES_PER_RESPONSE * (7 + MAX_LOG_MESSAGE_BYTES);

    var KNOWN_WORLDGEN_FEATURES = 0x7;
    var MAX_HANDLE_ORDINAL = 65536;
    var MAX_WORLDGEN_CELLS = 1 << 20;

    /** Live worker-side instances one worker may hold. Bounded so a cancelled create cannot grow forever. */
    var MAX_INSTANCES = 64;

    var CALL_RESPONSE_CEILING = HEADER_BYTES + RESPONSE_PAYLOAD_HEADER_BYTES + CALL_BODY_HEADER_BYTES
        + MAX_DETAIL_BYTES + MAX_PAYLOAD_BYTES + MAX_LOG_BLOCK_BYTES;

    var OP_VALIDATE = 1;
    var OP_CREATE = 2;
    var OP_WORLD_GEN_CALL = 3;
    var OP_BLOCK_BREAK_CALL = 4;
    var OP_DESTROY = 5;
    var OP_LOGS = 6;
    var OP_USE_CALL = 7;
    var OP_AI_CALL = 8;

    var NO_RUNTIME_MESSAGE = "No wasmi runtime is compiled into this WebGL worker; the emscripten artifact is missing.";

    var EMPTY_BYTES = new Uint8Array(0);
    var UTF8_ENCODER = new TextEncoder();
    var UTF8_DECODER = new TextDecoder("utf-8", { fatal: false });

    /**
     * Artifact file names tried, in order, when no explicit URL is configured.
     *
     * `survmine_wasm_host_webgl.js` is what Tools/WasmHost/webgl/build-webgl.sh stages and what
     * install-staging.sh copies into StreamingAssets. `survmine_wasm_host_runtime.js` is what the
     * worker-harness link emitted during the plugin integration audit. Trying both removes the
     * filename mismatch that made a perfectly good artifact look like a missing runtime.
     */
    var DEFAULT_ARTIFACT_URLS = ["survmine_wasm_host_webgl.js", "survmine_wasm_host_runtime.js"];

    /**
     * MODULARIZE export names accepted on the worker global. `SurvMineWasmHostModule` is the
     * build script's `-sEXPORT_NAME`; `SurvMineWasmHost` is what the audit link produced.
     */
    var FACTORY_GLOBAL_NAMES = ["SurvMineWasmHostModule", "SurvMineWasmHost"];

    /** A hung factory must be bounded by exactly one deadline, and it lives here. */
    var DEFAULT_TIMEOUT_MS = 5000;

    /** Caps on requests that arrive while the runtime is still starting. */
    var MAX_BUFFERED_REQUESTS = 64;
    var MAX_BUFFERED_BYTES = 32 * 1024 * 1024;

    /** Size of the probe detail buffer used to prove the native ABI before `ready`. */
    var PROBE_DETAIL_BYTES = 64;

    var STATUS = {
        Ok: 0,
        InvalidArgument: 1,
        InvalidHandle: 2,
        ValidationFailed: 3,
        AbiMismatch: 4,
        InitFailed: 5,
        Trap: 6,
        FuelExhausted: 7,
        TimeExhausted: 8,
        Disabled: 9,
        Busy: 10,
        NoData: 11,
        BufferTooSmall: 12,
        Panic: 13,
        HostUnavailable: 100
    };

    var STATUS_NAMES = (function () {
        var names = {};
        Object.keys(STATUS).forEach(function (key) {
            names[STATUS[key]] = key;
        });
        return names;
    })();

    var KNOWN_STATUS = (function () {
        var set = {};
        Object.keys(STATUS).forEach(function (key) {
            set[STATUS[key]] = true;
        });
        return set;
    })();

    /**
     * The 16 canonical C ABI v1 entry points, in `abi-surface.json` order, mapped to the property
     * names the runtime uses. All of them are required: the worker either speaks the whole surface
     * or announces `unavailable`, because a half-bound artifact would answer some operations with a
     * status nobody could interpret.
     */
    var INSTANCE_EXPORTS = [
        ["sm_host_instance_create", "create"],
        ["sm_host_instance_destroy", "destroy"],
        ["sm_host_instance_status", "status"],
        ["sm_host_instance_last_fuel", "lastFuel"],
        ["sm_host_instance_check_alloc", "checkAlloc"],
        ["sm_host_instance_take_log", "takeLog"],
        ["sm_host_instance_worldgen_available", "worldgenAvailable"],
        ["sm_host_instance_worldgen_features", "worldgenFeatures"],
        ["sm_host_instance_worldgen_call", "worldgenCall"],
        ["sm_host_instance_block_break_available", "blockBreakAvailable"],
        ["sm_host_instance_block_break_call", "blockBreakCall"],
        ["sm_host_instance_use_available", "useAvailable"],
        ["sm_host_instance_use_call", "useCall"],
        ["sm_host_instance_ai_available", "aiAvailable"],
        ["sm_host_instance_ai_call", "aiCall"]
    ];

    function messageOf(error) {
        if (!error) return "unknown error";
        if (typeof error === "string") return error;
        if (typeof error.message === "string" && error.message.length > 0) return error.message;
        return String(error);
    }

    /** An Error that carries a native status, so a dispatch path can forward it unchanged. */
    function nativeError(status, message) {
        var error = new Error(message);
        error.status = status;
        return error;
    }

    function view(bytes) {
        if (bytes instanceof Uint8Array) return bytes;
        if (bytes instanceof ArrayBuffer) return new Uint8Array(bytes);
        if (ArrayBuffer.isView(bytes)) return new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength);
        return null;
    }

    function readU16(bytes, offset) {
        return bytes[offset] | (bytes[offset + 1] << 8);
    }

    function readI32(bytes, offset) {
        return readU32(bytes, offset) | 0;
    }

    function readU32(bytes, offset) {
        return (bytes[offset] | (bytes[offset + 1] << 8) | (bytes[offset + 2] << 16) | (bytes[offset + 3] << 24)) >>> 0;
    }

    function readU64(bytes, offset) {
        var low = BigInt(readU32(bytes, offset));
        var high = BigInt(readU32(bytes, offset + 4));
        return (high << 32n) | low;
    }

    function writeU16(bytes, offset, value) {
        bytes[offset] = value & 0xFF;
        bytes[offset + 1] = (value >>> 8) & 0xFF;
    }

    function writeU32(bytes, offset, value) {
        bytes[offset] = value & 0xFF;
        bytes[offset + 1] = (value >>> 8) & 0xFF;
        bytes[offset + 2] = (value >>> 16) & 0xFF;
        bytes[offset + 3] = (value >>> 24) & 0xFF;
    }

    function writeU64(bytes, offset, value) {
        var big = toBigInt(value);
        writeU32(bytes, offset, Number(big & 0xFFFFFFFFn));
        writeU32(bytes, offset + 4, Number((big >> 32n) & 0xFFFFFFFFn));
    }

    function toBigInt(value) {
        if (typeof value === "bigint") return value;
        if (typeof value === "number" && Number.isFinite(value) && Number.isInteger(value)) return BigInt(value);
        throw new TypeError("a 64-bit field needs an integer value.");
    }

    function matchesMagic(bytes, offset, magic) {
        for (var i = 0; i < magic.length; i++) {
            if (bytes[offset + i] !== magic[i]) return false;
        }
        return true;
    }

    function isKnownOp(op) {
        return op >= OP_VALIDATE && op <= OP_AI_CALL;
    }

    function isCallOp(op) {
        return op >= OP_CREATE && op <= OP_AI_CALL;
    }

    function isGuestCallOp(op) {
        return op === OP_WORLD_GEN_CALL || op === OP_BLOCK_BREAK_CALL || op === OP_USE_CALL || op === OP_AI_CALL;
    }

    function isKnownStatus(status) {
        return KNOWN_STATUS[status] === true;
    }

    function statusName(status) {
        return STATUS_NAMES[status] || ("status " + status);
    }

    function defaultStatusMessage(entryPoint, status) {
        return entryPoint + " answered " + statusName(status) + " without a detail.";
    }

    // ---- budget codec -----------------------------------------------------------------------

    function encodeBudget(budget) {
        var bytes = new Uint8Array(BUDGET_BYTES);
        var data = new DataView(bytes.buffer);
        data.setUint32(0, budget.abiVersion >>> 0, true);
        data.setUint32(4, budget.maxModuleBytes >>> 0, true);
        data.setBigUint64(8, BigInt(budget.maxMemoryBytes), true);
        data.setBigUint64(16, BigInt(budget.maxFuelPerCall), true);
        data.setBigUint64(24, BigInt(budget.maxTimePerCallMicros), true);
        data.setBigUint64(32, BigInt(budget.fuelSlice), true);
        data.setUint32(40, budget.maxTableElements >>> 0, true);
        data.setUint32(44, budget.maxLogEntries >>> 0, true);
        data.setUint32(48, budget.maxLogBytes >>> 0, true);
        data.setUint32(52, budget.reserved >>> 0, true);
        return bytes;
    }

    /**
     * Reads and validates the 56-byte budget block. Returns null when the block is out of range or
     * is not a legal ABI v1 budget (foreign ABI version, non-zero reserved word, non-positive
     * limit, fuel slice above the per-call fuel) — the same rule as the C# TryReadBudget.
     */
    function decodeBudget(bytes, offset) {
        if (offset < 0 || offset + BUDGET_BYTES > bytes.length) return null;
        var data = new DataView(bytes.buffer, bytes.byteOffset + offset, BUDGET_BYTES);
        var budget = {
            abiVersion: data.getUint32(0, true),
            maxModuleBytes: data.getUint32(4, true),
            maxMemoryBytes: Number(data.getBigUint64(8, true)),
            maxFuelPerCall: Number(data.getBigUint64(16, true)),
            maxTimePerCallMicros: Number(data.getBigUint64(24, true)),
            fuelSlice: Number(data.getBigUint64(32, true)),
            maxTableElements: data.getUint32(40, true),
            maxLogEntries: data.getUint32(44, true),
            maxLogBytes: data.getUint32(48, true),
            reserved: data.getUint32(52, true)
        };
        return isValidBudget(budget) ? budget : null;
    }

    function isValidBudget(budget) {
        if (!budget) return false;
        return budget.abiVersion === ABI_VERSION
            && budget.reserved === 0
            && budget.maxModuleBytes > 0
            && budget.maxMemoryBytes > 0
            && budget.maxFuelPerCall > 0
            && budget.maxTimePerCallMicros > 0
            && budget.fuelSlice > 0
            && budget.fuelSlice <= budget.maxFuelPerCall
            && budget.maxTableElements > 0
            && budget.maxLogEntries > 0
            && budget.maxLogBytes > 0;
    }

    // ---- envelope ceilings ------------------------------------------------------------------

    /**
     * Ceiling for one request envelope of `op`. Mirrors
     * WebGlWasmWorkerProtocol.MaxRequestEnvelopeBytes; Validate keeps the original value so its
     * golden fixtures stay exact.
     */
    function maxRequestEnvelopeBytes(op) {
        switch (op) {
            case OP_VALIDATE:
                return MAX_ENVELOPE_BYTES;
            case OP_CREATE:
                return HEADER_BYTES + 4 + MAX_MODULE_BYTES + BUDGET_BYTES + 4 + MAX_CATALOG_BYTES;
            case OP_WORLD_GEN_CALL:
                return HEADER_BYTES + 4 + WORLDGEN_CONTEXT_BYTES + 4 + MAX_SNAPSHOT_BYTES + 4;
            case OP_BLOCK_BREAK_CALL:
                return HEADER_BYTES + 4 + BLOCK_BREAK_CONTEXT_BYTES + 4;
            case OP_USE_CALL:
                return HEADER_BYTES + 4 + USE_CONTEXT_BYTES + 4;
            case OP_AI_CALL:
                return HEADER_BYTES + 12 + MAX_AI_INPUT_BYTES;
            case OP_DESTROY:
            case OP_LOGS:
                return HEADER_BYTES + 4;
            default:
                return HEADER_BYTES;
        }
    }

    /** Ceiling for one response envelope of `op`. Mirrors MaxResponseEnvelopeBytes. */
    function maxResponseEnvelopeBytes(op) {
        switch (op) {
            case OP_VALIDATE:
                return HEADER_BYTES + RESPONSE_PAYLOAD_HEADER_BYTES + MAX_DETAIL_BYTES;
            case OP_CREATE:
                return CALL_RESPONSE_CEILING + CREATE_TAIL_BYTES;
            case OP_WORLD_GEN_CALL:
            case OP_BLOCK_BREAK_CALL:
            case OP_DESTROY:
            case OP_LOGS:
                return CALL_RESPONSE_CEILING;
            case OP_USE_CALL:
                // A use body is a call body whose payload is bounded by the SMGO envelope.
                return HEADER_BYTES + RESPONSE_PAYLOAD_HEADER_BYTES + CALL_BODY_HEADER_BYTES
                    + MAX_DETAIL_BYTES + MAX_USE_OUTPUT_BYTES + MAX_LOG_BLOCK_BYTES;
            case OP_AI_CALL:
                return HEADER_BYTES + RESPONSE_PAYLOAD_HEADER_BYTES + CALL_BODY_HEADER_BYTES
                    + MAX_DETAIL_BYTES + MAX_AI_OUTPUT_BYTES + MAX_LOG_BLOCK_BYTES;
            default:
                return HEADER_BYTES;
        }
    }

    // ---- request codec ----------------------------------------------------------------------

    function writeHeader(target, magic, op, requestId, payloadLength) {
        target[0] = magic[0];
        target[1] = magic[1];
        target[2] = magic[2];
        target[3] = magic[3];
        writeU16(target, 4, VERSION);
        target[6] = op;
        target[7] = 0;
        writeU32(target, 8, requestId);
        writeU32(target, 12, payloadLength);
        writeU32(target, 16, 0);
    }

    /** Encodes one validate request. Throws rather than clamping an impossible request. */
    function encodeValidateRequest(requestId, moduleBytes, budget) {
        var module = view(moduleBytes);
        if (!module) throw new TypeError("moduleBytes must be a byte array.");
        if (!Number.isInteger(requestId) || requestId <= 0) throw new RangeError("requestId must be >= 1.");
        if (module.length === 0) throw new RangeError("A validate request needs a non-empty module.");
        if (module.length > MAX_MODULE_BYTES) throw new RangeError("Module exceeds the wire ceiling.");
        if (!isValidBudget(budget)) throw new RangeError("budget is not a valid ABI v1 budget.");
        if (module.length > budget.maxModuleBytes) throw new RangeError("Module exceeds budget.maxModuleBytes.");

        var payloadLength = 4 + module.length + BUDGET_BYTES;
        var bytes = new Uint8Array(HEADER_BYTES + payloadLength);
        writeHeader(bytes, REQUEST_MAGIC, OP_VALIDATE, requestId, payloadLength);
        writeU32(bytes, HEADER_BYTES, module.length);
        bytes.set(module, HEADER_BYTES + 4);
        bytes.set(encodeBudget(budget), HEADER_BYTES + 4 + module.length);
        return bytes;
    }

    /** Decodes and validates a request envelope; returns null on any malformed input. */
    function decodeRequest(buffer) {
        var bytes = view(buffer);
        if (!bytes || bytes.length < HEADER_BYTES) return null;
        if (!matchesMagic(bytes, 0, REQUEST_MAGIC)) return null;
        if (readU16(bytes, 4) !== VERSION) return null;
        if (bytes[7] !== 0) return null;
        if (readU32(bytes, 16) !== 0) return null;
        if (!isKnownOp(bytes[6])) return null;
        if (bytes.length > maxRequestEnvelopeBytes(bytes[6])) return null;
        var requestId = readU32(bytes, 8);
        if (requestId === 0) return null;
        var payloadLength = readU32(bytes, 12);
        if (payloadLength !== bytes.length - HEADER_BYTES) return null;
        return { op: bytes[6], requestId: requestId, payloadOffset: HEADER_BYTES, payloadLength: payloadLength };
    }

    /** Reads the validate payload of an already decoded request; null when it is inconsistent. */
    function readValidatePayload(buffer, request) {
        var bytes = view(buffer);
        if (!bytes || !request || request.op !== OP_VALIDATE) return null;
        if (request.payloadOffset < HEADER_BYTES) return null;
        if (request.payloadLength < 4 + BUDGET_BYTES) return null;
        if (request.payloadOffset + request.payloadLength > bytes.length) return null;

        var moduleLength = readU32(bytes, request.payloadOffset);
        if (moduleLength === 0 || moduleLength > MAX_MODULE_BYTES) return null;
        if (moduleLength !== request.payloadLength - 4 - BUDGET_BYTES) return null;

        var moduleOffset = request.payloadOffset + 4;
        var budget = decodeBudget(bytes, moduleOffset + moduleLength);
        if (!isValidBudget(budget)) return null;
        return {
            moduleOffset: moduleOffset,
            moduleLength: moduleLength,
            budget: budget,
            module: bytes.subarray(moduleOffset, moduleOffset + moduleLength)
        };
    }

    /** Shared `[u32 moduleLength][module][budget]` reader used by Validate and Create. */
    function readModuleAndBudget(bytes, request) {
        if (request.payloadLength < 4 + BUDGET_BYTES) return null;
        var moduleLength = readU32(bytes, request.payloadOffset);
        if (moduleLength === 0 || moduleLength > MAX_MODULE_BYTES) return null;
        if (moduleLength > request.payloadLength - 4 - BUDGET_BYTES) return null;
        var moduleOffset = request.payloadOffset + 4;
        var budget = decodeBudget(bytes, moduleOffset + moduleLength);
        if (!isValidBudget(budget)) return null;
        return {
            moduleOffset: moduleOffset,
            moduleLength: moduleLength,
            budget: budget,
            module: bytes.subarray(moduleOffset, moduleOffset + moduleLength),
            end: moduleOffset + moduleLength + BUDGET_BYTES
        };
    }

    /** Reads a Create payload: `[u32 moduleLength][module][budget][u32 catalogLength][catalog]`. */
    function readCreatePayload(buffer, request) {
        var bytes = view(buffer);
        if (!bytes || !request || request.op !== OP_CREATE) return null;
        var payloadEnd = request.payloadOffset + request.payloadLength;
        if (payloadEnd > bytes.length) return null;
        var head = readModuleAndBudget(bytes, request);
        if (!head) return null;
        var cursor = head.end;
        if (cursor + 4 > payloadEnd) return null;
        var catalogLength = readU32(bytes, cursor);
        if (catalogLength > MAX_CATALOG_BYTES) return null;
        cursor += 4;
        if (cursor + catalogLength !== payloadEnd) return null;
        return {
            module: head.module,
            budget: head.budget,
            catalog: bytes.subarray(cursor, cursor + catalogLength)
        };
    }

    /**
     * Reads and validates a worldgen context. Refuses a foreign ABI version, a non-zero reserved
     * word, non-positive dimensions and a cell count above the native cap.
     */
    function readWorldGenContext(bytes, offset) {
        if (offset < 0 || offset + WORLDGEN_CONTEXT_BYTES > bytes.length) return null;
        var context = {
            abiVersion: readU32(bytes, offset),
            seed: readU32(bytes, offset + 4),
            chunkX: readI32(bytes, offset + 8),
            chunkY: readI32(bytes, offset + 12),
            passIndex: readU32(bytes, offset + 16),
            width: readU32(bytes, offset + 20),
            height: readU32(bytes, offset + 24),
            reserved0: readU32(bytes, offset + 28)
        };
        if (context.abiVersion !== ABI_VERSION) return null;
        if (context.reserved0 !== 0) return null;
        if (context.width <= 0 || context.height <= 0) return null;
        if (context.width * context.height > MAX_WORLDGEN_CELLS) return null;
        return context;
    }

    /**
     * Reads and validates a block-break context. Refuses a foreign ABI version, a handle that is
     * neither a dense block handle nor air, and a layer outside Front/Back.
     */
    function readBlockBreakContext(bytes, offset) {
        if (offset < 0 || offset + BLOCK_BREAK_CONTEXT_BYTES > bytes.length) return null;
        var context = {
            abiVersion: readU32(bytes, offset),
            seed: readU32(bytes, offset + 4),
            worldX: readI32(bytes, offset + 8),
            worldY: readI32(bytes, offset + 12),
            blockHandle: readU32(bytes, offset + 16),
            layer: readU32(bytes, offset + 20)
        };
        if (context.abiVersion !== ABI_VERSION) return null;
        if (context.blockHandle < 1 || context.blockHandle > MAX_HANDLE_ORDINAL) return null;
        if (context.layer > 1) return null;
        return context;
    }

    /** Reads a WorldGenCall payload; the snapshot stays a view into the caller's buffer. */
    function readWorldGenCallPayload(buffer, request) {
        var bytes = view(buffer);
        if (!bytes || !request || request.op !== OP_WORLD_GEN_CALL) return null;
        var end = request.payloadOffset + request.payloadLength;
        if (end > bytes.length) return null;
        var cursor = request.payloadOffset;
        if (cursor + 4 + WORLDGEN_CONTEXT_BYTES + 4 > end) return null;

        var instanceHandle = readU32(bytes, cursor);
        if (instanceHandle === 0) return null;
        cursor += 4;

        var context = readWorldGenContext(bytes, cursor);
        if (!context) return null;
        cursor += WORLDGEN_CONTEXT_BYTES;

        var snapshotLength = readU32(bytes, cursor);
        if (snapshotLength === 0 || snapshotLength > MAX_SNAPSHOT_BYTES) return null;
        cursor += 4;
        if (cursor + snapshotLength + 4 !== end) return null;

        var snapshotOffset = cursor;
        cursor += snapshotLength;

        var commandsCapacity = readU32(bytes, cursor);
        if (commandsCapacity === 0 || commandsCapacity > MAX_PAYLOAD_BYTES) return null;

        return {
            instanceHandle: instanceHandle,
            context: context,
            snapshotOffset: snapshotOffset,
            snapshotLength: snapshotLength,
            snapshot: bytes.subarray(snapshotOffset, snapshotOffset + snapshotLength),
            commandsCapacity: commandsCapacity
        };
    }

    /** Reads a BlockBreakCall payload. */
    function readBlockBreakCallPayload(buffer, request) {
        var bytes = view(buffer);
        if (!bytes || !request || request.op !== OP_BLOCK_BREAK_CALL) return null;
        var end = request.payloadOffset + request.payloadLength;
        if (end > bytes.length) return null;
        if (request.payloadOffset + 4 + BLOCK_BREAK_CONTEXT_BYTES + 4 !== end) return null;

        var instanceHandle = readU32(bytes, request.payloadOffset);
        if (instanceHandle === 0) return null;
        var context = readBlockBreakContext(bytes, request.payloadOffset + 4);
        if (!context) return null;
        var dropsCapacity = readU32(bytes, request.payloadOffset + 4 + BLOCK_BREAK_CONTEXT_BYTES);
        if (dropsCapacity === 0 || dropsCapacity > MAX_PAYLOAD_BYTES) return null;

        return { instanceHandle: instanceHandle, context: context, dropsCapacity: dropsCapacity };
    }

    /** Reads a WasmUseContext: eight u32 in declaration order. */
    function readUseContext(bytes, offset) {
        if (offset < 0 || offset + USE_CONTEXT_BYTES > bytes.length) return null;
        return {
            abiVersion: readU32(bytes, offset),
            seed: readU32(bytes, offset + 4),
            worldX: readI32(bytes, offset + 8),
            worldY: readI32(bytes, offset + 12),
            blockHandle: readU32(bytes, offset + 16),
            layer: readU32(bytes, offset + 20),
            itemHandle: readU32(bytes, offset + 24),
            itemCount: readU32(bytes, offset + 28)
        };
    }

    /**
     * Reads a UseCall payload: [u32 instanceHandle][WasmUseContext 32][u32 commandsCapacity].
     *
     * The capacity ceiling is the SMGO envelope, not the generic payload ceiling: the worker sizes its
     * output buffer from this word, and a larger value would ask for an output no decoder accepts.
     */
    function readUseCallPayload(buffer, request) {
        var bytes = view(buffer);
        if (!bytes || !request || request.op !== OP_USE_CALL) return null;
        var end = request.payloadOffset + request.payloadLength;
        if (end > bytes.length) return null;
        if (request.payloadOffset + 4 + USE_CONTEXT_BYTES + 4 !== end) return null;

        var instanceHandle = readU32(bytes, request.payloadOffset);
        if (instanceHandle === 0) return null;
        var context = readUseContext(bytes, request.payloadOffset + 4);
        if (!context) return null;
        var commandsCapacity = readU32(bytes, request.payloadOffset + 4 + USE_CONTEXT_BYTES);
        if (commandsCapacity === 0 || commandsCapacity > MAX_USE_OUTPUT_BYTES) return null;

        return { instanceHandle: instanceHandle, context: context, commandsCapacity: commandsCapacity };
    }

    function readAiCallPayload(buffer, request) {
        var bytes = view(buffer);
        if (!bytes || !request || request.op !== OP_AI_CALL || request.payloadOffset < HEADER_BYTES) return null;
        var start = request.payloadOffset, end = start + request.payloadLength;
        if (end > bytes.length || end - start < 12) return null;
        var instanceHandle = readU32(bytes, start), length = readU32(bytes, start + 4);
        if (!instanceHandle || !length || length > MAX_AI_INPUT_BYTES || start + 12 + length !== end) return null;
        var capacity = readU32(bytes, start + 8 + length);
        if (!capacity || capacity > MAX_AI_OUTPUT_BYTES) return null;
        return { instanceHandle: instanceHandle, input: bytes.subarray(start + 8, start + 8 + length), commandsCapacity: capacity };
    }

    /** Reads the one-word payload of a Destroy or Logs request. */
    function readInstanceHandlePayload(buffer, request) {
        var bytes = view(buffer);
        if (!bytes || !request) return null;
        if (request.op !== OP_DESTROY && request.op !== OP_LOGS) return null;
        var end = request.payloadOffset + request.payloadLength;
        if (end > bytes.length) return null;
        if (request.payloadOffset + 4 !== end) return null;
        var instanceHandle = readU32(bytes, request.payloadOffset);
        if (instanceHandle === 0) return null;
        return { instanceHandle: instanceHandle };
    }

    // ---- call body codec --------------------------------------------------------------------

    function truncateUtf8(text, cap) {
        var bytes = UTF8_ENCODER.encode(String(text));
        if (bytes.length <= cap) return bytes;
        var end = cap;
        while (end > 0 && (bytes[end] & 0xC0) === 0x80) end--;
        return bytes.subarray(0, end);
    }

    /**
     * Validates and sizes one call body without allocating it. Returns the plan `writeCallBody`
     * consumes, or throws when the body could not be read back by WebGlWasmWorkerCallBody.TryRead.
     */
    function planCallBody(op, fields) {
        if (!isCallOp(op)) throw new RangeError("Operation " + op + " does not carry a call body.");
        var body = fields || {};
        var requiredCapacity = body.requiredCapacity === undefined ? 0 : body.requiredCapacity;
        if (!Number.isInteger(requiredCapacity) || requiredCapacity < 0 || requiredCapacity > 0xFFFFFFFF) {
            throw new RangeError("requiredCapacity must be a u32.");
        }
        var messageBytes = body.message ? UTF8_ENCODER.encode(String(body.message)) : EMPTY_BYTES;
        if (messageBytes.length > MAX_DETAIL_BYTES) {
            throw new RangeError("A call body message is " + messageBytes.length + " bytes, the cap is " + MAX_DETAIL_BYTES + ".");
        }

        var payload = body.payload === undefined || body.payload === null ? null : view(body.payload);
        var payloadLength = body.payloadLength === undefined
            ? (payload ? payload.length : 0)
            : body.payloadLength;
        var payloadCeiling = op === OP_AI_CALL ? MAX_AI_OUTPUT_BYTES : op === OP_USE_CALL ? MAX_USE_OUTPUT_BYTES : MAX_PAYLOAD_BYTES;
        if (!Number.isInteger(payloadLength) || payloadLength < 0 || payloadLength > payloadCeiling) {
            throw new RangeError("A call body payload length must be 0.." + payloadCeiling + " for op " + op + ".");
        }
        if (payloadLength > 0) {
            if (!payload) throw new RangeError("A call body payload length above 0 needs payload bytes.");
            if (payloadLength > payload.length) throw new RangeError("Call body payload bytes do not fit the source buffer.");
            if (!isGuestCallOp(op)) {
                throw new RangeError("Operation " + op + " cannot carry a payload.");
            }
        }

        var logs = body.logs || [];
        if (!Array.isArray(logs)) throw new RangeError("Call body logs must be an array.");
        if (logs.length > MAX_LOG_ENTRIES_PER_RESPONSE) {
            throw new RangeError("A call body carries " + logs.length + " log entries, the cap is " + MAX_LOG_ENTRIES_PER_RESPONSE + ".");
        }

        var logBytes = 0;
        var encodedLogs = new Array(logs.length);
        for (var i = 0; i < logs.length; i++) {
            var entry = logs[i] || {};
            var level = entry.level;
            if (!Number.isInteger(level) || level < 0 || level > 3) {
                throw new RangeError("Log entry " + i + " has unknown level " + level + ".");
            }
            var line = entry.message === undefined || entry.message === null ? "" : String(entry.message);
            var lineBytes = UTF8_ENCODER.encode(line);
            if (lineBytes.length === 0 || lineBytes.length > MAX_LOG_MESSAGE_BYTES) {
                throw new RangeError("Log entry " + i + " is " + lineBytes.length + " UTF-8 bytes, allowed 1.." + MAX_LOG_MESSAGE_BYTES + ".");
            }
            encodedLogs[i] = { level: level, bytes: lineBytes };
            logBytes += 7 + lineBytes.length;
        }

        var tailBytes = op === OP_CREATE ? CREATE_TAIL_BYTES : 0;
        var total = CALL_BODY_HEADER_BYTES + messageBytes.length + payloadLength + logBytes + tailBytes;
        return {
            messageBytes: messageBytes,
            payload: payload,
            payloadLength: payloadLength,
            logs: encodedLogs,
            tailBytes: tailBytes,
            total: total
        };
    }

    /** Writes a planned call body at `offset`; returns the offset just past it. */
    function writeCallBody(target, offset, op, body, plan) {
        var message = plan.messageBytes;
        writeU64(target, offset, body.fuel === undefined ? 0n : body.fuel);
        writeU32(target, offset + 8, plan.payloadLength);
        writeU32(target, offset + 12, plan.logs.length);
        writeU32(target, offset + 16, body.droppedLogs === undefined ? 0 : body.droppedLogs >>> 0);
        writeU32(target, offset + 20, message.length);
        writeU32(target, offset + 24, body.requiredCapacity === undefined ? 0 : body.requiredCapacity);

        var cursor = offset + CALL_BODY_HEADER_BYTES;
        if (message.length > 0) {
            target.set(message, cursor);
            cursor += message.length;
        }
        if (plan.payloadLength > 0) {
            target.set(plan.payload.subarray(0, plan.payloadLength), cursor);
            cursor += plan.payloadLength;
        }
        for (var i = 0; i < plan.logs.length; i++) {
            var entry = plan.logs[i];
            target[cursor] = entry.level;
            writeU16(target, cursor + 1, 0);
            writeU32(target, cursor + 3, entry.bytes.length);
            cursor += 7;
            target.set(entry.bytes, cursor);
            cursor += entry.bytes.length;
        }
        if (op === OP_CREATE) {
            writeU32(target, cursor, body.instanceHandle === undefined ? 0 : body.instanceHandle >>> 0);
            writeU32(target, cursor + 4, body.snapshotVersion === undefined ? 0 : body.snapshotVersion | 0);
            writeU32(target, cursor + 8, body.features === undefined ? 0 : body.features >>> 0);
            target[cursor + 12] = body.hasWorldGenHook ? 1 : 0;
            target[cursor + 13] = body.hasBlockBreakHook ? 1 : 0;
            target[cursor + 14] = body.hasUseHook ? 1 : 0;
            target[cursor + 15] = body.hasAiHook ? 1 : 0;
            cursor += CREATE_TAIL_BYTES;
        }
        if (cursor !== offset + plan.total) {
            throw new RangeError("The call body encoded to " + (cursor - offset) + " bytes but " + plan.total + " were planned.");
        }
        return cursor;
    }

    /** Encodes one standalone call body (no envelope). Used by the tests and the goldens. */
    function encodeCallBody(op, fields) {
        var plan = planCallBody(op, fields);
        var bytes = new Uint8Array(plan.total);
        writeCallBody(bytes, 0, op, fields || {}, plan);
        if (!decodeCallBody(bytes, 0, bytes.length, op, STATUS.Ok)) {
            throw new RangeError("The encoder produced a call body the decoder rejects.");
        }
        return bytes;
    }

    /**
     * Reads and fully validates one call body, mirroring WebGlWasmWorkerCallBody.TryRead. Returns
     * null on any malformed field; a caller must treat null as a protocol violation.
     */
    function decodeCallBody(buffer, bodyOffset, bodyLength, op, status) {
        var bytes = view(buffer);
        if (!bytes) return null;
        if (!isCallOp(op)) return null;
        if (bodyOffset < 0 || bodyLength < CALL_BODY_HEADER_BYTES) return null;
        if (bodyOffset + bodyLength > bytes.length) return null;

        var end = bodyOffset + bodyLength;
        var fuel = readU64(bytes, bodyOffset);
        var payloadLength = readU32(bytes, bodyOffset + 8);
        var logCount = readU32(bytes, bodyOffset + 12);
        var droppedLogs = readU32(bytes, bodyOffset + 16);
        var messageLength = readU32(bytes, bodyOffset + 20);
        var requiredCapacity = readU32(bytes, bodyOffset + 24);
        if (status === STATUS.BufferTooSmall) {
            if (!isGuestCallOp(op) || requiredCapacity === 0) return null;
        } else if (requiredCapacity !== 0) return null;
        var readPayloadCeiling = op === OP_AI_CALL ? MAX_AI_OUTPUT_BYTES : op === OP_USE_CALL ? MAX_USE_OUTPUT_BYTES : MAX_PAYLOAD_BYTES;
        if (payloadLength > readPayloadCeiling) return null;
        if (logCount > MAX_LOG_ENTRIES_PER_RESPONSE) return null;
        if (messageLength > MAX_DETAIL_BYTES) return null;

        var cursor = bodyOffset + CALL_BODY_HEADER_BYTES;

        if (status === STATUS.Ok) {
            if (messageLength !== 0) return null;
        } else {
            if (messageLength === 0) return null;
            if (cursor + messageLength > end) return null;
        }

        var message = messageLength === 0 ? "" : UTF8_DECODER.decode(bytes.subarray(cursor, cursor + messageLength));
        if (messageLength !== 0 && message.length === 0) return null;
        cursor += messageLength;

        if (cursor + payloadLength > end) return null;
        var payloadOffset = cursor;
        cursor += payloadLength;
        if (payloadLength !== 0) {
            if (status !== STATUS.Ok) return null;
            if (!isGuestCallOp(op)) return null;
        }

        var logs = [];
        for (var i = 0; i < logCount; i++) {
            if (cursor + 7 > end) return null;
            var level = bytes[cursor];
            if (level > 3) return null;
            if (readU16(bytes, cursor + 1) !== 0) return null;
            var lineLength = readU32(bytes, cursor + 3);
            if (lineLength === 0 || lineLength > MAX_LOG_MESSAGE_BYTES) return null;
            cursor += 7;
            if (cursor + lineLength > end) return null;
            var line = UTF8_DECODER.decode(bytes.subarray(cursor, cursor + lineLength));
            if (line.length === 0) return null;
            cursor += lineLength;
            logs.push({ level: level, message: line });
        }

        var instanceHandle = 0;
        var snapshotVersion = 0;
        var features = 0;
        var hasWorldGenHook = false;
        var hasBlockBreakHook = false;
        var hasUseHook = false;
        var hasAiHook = false;
        if (op === OP_CREATE) {
            if (end - cursor !== CREATE_TAIL_BYTES) return null;
            instanceHandle = readU32(bytes, cursor);
            snapshotVersion = readI32(bytes, cursor + 4);
            features = readU32(bytes, cursor + 8);
            var rawHasWorldGen = bytes[cursor + 12];
            var rawHasBlockBreak = bytes[cursor + 13];
            var rawHasUse = bytes[cursor + 14];
            var rawHasAi = bytes[cursor + 15];
            if (features > KNOWN_WORLDGEN_FEATURES) return null;
            if (rawHasWorldGen > 1 || rawHasBlockBreak > 1 || rawHasUse > 1 || rawHasAi > 1) return null;
            if (status === STATUS.Ok && instanceHandle === 0) return null;
            hasWorldGenHook = rawHasWorldGen !== 0;
            hasBlockBreakHook = rawHasBlockBreak !== 0;
            hasUseHook = rawHasUse !== 0;
            hasAiHook = rawHasAi !== 0;
            cursor = end;
        }

        if (cursor !== end) return null;

        return {
            fuel: fuel,
            payloadLength: payloadLength,
            requiredCapacity: requiredCapacity,
            message: message,
            logs: logs,
            droppedLogs: droppedLogs,
            instanceHandle: instanceHandle,
            snapshotVersion: snapshotVersion,
            features: features,
            hasWorldGenHook: hasWorldGenHook,
            hasBlockBreakHook: hasBlockBreakHook,
            hasUseHook: hasUseHook,
            hasAiHook: hasAiHook,
            payloadOffset: payloadOffset
        };
    }

    // ---- response codec ---------------------------------------------------------------------

    function encodeStatusResponse(requestId, op, status, body) {
        var payload = body || EMPTY_BYTES;
        var total = HEADER_BYTES + RESPONSE_PAYLOAD_HEADER_BYTES + payload.length;
        if (total > maxResponseEnvelopeBytes(op)) {
            throw new RangeError("A " + op + " response of " + total + " bytes is above its " + maxResponseEnvelopeBytes(op) + "-byte ceiling.");
        }
        var bytes = new Uint8Array(total);
        writeHeader(bytes, RESPONSE_MAGIC, op, requestId, RESPONSE_PAYLOAD_HEADER_BYTES + payload.length);
        writeU16(bytes, HEADER_BYTES, status);
        writeU32(bytes, HEADER_BYTES + 2, payload.length);
        if (payload.length > 0) bytes.set(payload, HEADER_BYTES + RESPONSE_PAYLOAD_HEADER_BYTES);
        return bytes;
    }

    /**
     * Encodes one success response. Validate carries no body; every call op carries a call body.
     * The body is re-read with `decodeCallBody` before the envelope is returned, so an encoder bug
     * cannot put a malformed body on the wire.
     */
    function encodeOk(requestId, op, fields) {
        if (!isKnownOp(op)) throw new RangeError("Unknown operation " + op + ".");
        if (op === OP_VALIDATE) {
            if (fields) throw new RangeError("A validate success carries no body.");
            return encodeStatusResponse(requestId, op, STATUS.Ok, EMPTY_BYTES);
        }

        var body = fields || {};
        var plan = planCallBody(op, body);
        var total = HEADER_BYTES + RESPONSE_PAYLOAD_HEADER_BYTES + plan.total;
        if (total > maxResponseEnvelopeBytes(op)) {
            throw new RangeError("A " + op + " response of " + total + " bytes is above its " + maxResponseEnvelopeBytes(op) + "-byte ceiling.");
        }
        var bytes = new Uint8Array(total);
        writeHeader(bytes, RESPONSE_MAGIC, op, requestId, RESPONSE_PAYLOAD_HEADER_BYTES + plan.total);
        writeU16(bytes, HEADER_BYTES, STATUS.Ok);
        writeU32(bytes, HEADER_BYTES + 2, plan.total);
        writeCallBody(bytes, HEADER_BYTES + RESPONSE_PAYLOAD_HEADER_BYTES, op, body, plan);
        if (!decodeCallBody(bytes, HEADER_BYTES + RESPONSE_PAYLOAD_HEADER_BYTES, plan.total, op, STATUS.Ok)) {
            throw new RangeError("The encoder produced a call body the decoder rejects.");
        }
        return bytes;
    }

    /**
     * Encodes one failure response with a mandatory, bounded UTF-8 detail. Validate keeps the
     * original "body is the message" layout; a call op wraps the message in a call body so the host
     * has exactly one body parser.
     */
    function encodeError(requestId, op, status, message, extra) {
        if (status === STATUS.Ok) throw new RangeError("A failure cannot carry status Ok.");
        if (!isKnownStatus(status)) throw new RangeError("Unknown status " + status + ".");
        if (!message) throw new RangeError("A failure response must explain itself.");
        if (!isKnownOp(op)) throw new RangeError("Unknown operation " + op + ".");
        if (status === STATUS.BufferTooSmall && !isGuestCallOp(op)) {
            throw new RangeError("BufferTooSmall is only valid for output calls.");
        }

        var detail = truncateUtf8(message, MAX_DETAIL_BYTES);
        if (detail.length === 0) detail = truncateUtf8("failed", MAX_DETAIL_BYTES);

        if (!isCallOp(op)) return encodeStatusResponse(requestId, op, status, detail);

        var fields = extra || {};
        var body = {
            fuel: fields.fuel === undefined ? 0n : fields.fuel,
            payloadLength: 0,
            message: UTF8_DECODER.decode(detail),
            logs: fields.logs || [],
            droppedLogs: fields.droppedLogs === undefined ? 0 : fields.droppedLogs,
            requiredCapacity: fields.requiredCapacity === undefined ? 0 : fields.requiredCapacity,
            instanceHandle: 0,
            snapshotVersion: 0,
            features: 0,
            hasWorldGenHook: false,
            hasBlockBreakHook: false
        };
        var plan = planCallBody(op, body);
        var total = HEADER_BYTES + RESPONSE_PAYLOAD_HEADER_BYTES + plan.total;
        if (total > maxResponseEnvelopeBytes(op)) {
            throw new RangeError("A " + op + " failure response of " + total + " bytes is above its ceiling.");
        }
        var bytes = new Uint8Array(total);
        writeHeader(bytes, RESPONSE_MAGIC, op, requestId, RESPONSE_PAYLOAD_HEADER_BYTES + plan.total);
        writeU16(bytes, HEADER_BYTES, status);
        writeU32(bytes, HEADER_BYTES + 2, plan.total);
        writeCallBody(bytes, HEADER_BYTES + RESPONSE_PAYLOAD_HEADER_BYTES, op, body, plan);
        if (!decodeCallBody(bytes, HEADER_BYTES + RESPONSE_PAYLOAD_HEADER_BYTES, plan.total, op, status)) {
            throw new RangeError("The encoder produced a failure call body the decoder rejects.");
        }
        return bytes;
    }

    /** Decodes and validates a response envelope; null on any malformed input. */
    function decodeResponse(buffer) {
        var bytes = view(buffer);
        if (!bytes || bytes.length < HEADER_BYTES + RESPONSE_PAYLOAD_HEADER_BYTES) return null;
        if (!matchesMagic(bytes, 0, RESPONSE_MAGIC)) return null;
        if (readU16(bytes, 4) !== VERSION) return null;
        if (bytes[7] !== 0) return null;
        if (readU32(bytes, 16) !== 0) return null;
        if (!isKnownOp(bytes[6])) return null;

        var op = bytes[6];
        if (bytes.length > maxResponseEnvelopeBytes(op)) return null;

        var requestId = readU32(bytes, 8);
        if (requestId === 0) return null;
        var payloadLength = readU32(bytes, 12);
        if (payloadLength !== bytes.length - HEADER_BYTES) return null;
        if (payloadLength < RESPONSE_PAYLOAD_HEADER_BYTES) return null;

        var status = readU16(bytes, HEADER_BYTES);
        if (!isKnownStatus(status)) return null;
        if (status === STATUS.BufferTooSmall && !isGuestCallOp(op)) return null;
        var bodyLength = readU32(bytes, HEADER_BYTES + 2);
        if (bodyLength !== payloadLength - RESPONSE_PAYLOAD_HEADER_BYTES) return null;

        var bodyOffset = HEADER_BYTES + RESPONSE_PAYLOAD_HEADER_BYTES;
        var response = {
            op: op,
            requestId: requestId,
            status: status,
            message: "",
            bodyOffset: bodyOffset,
            bodyLength: bodyLength,
            fuel: 0n,
            payloadOffset: bodyOffset,
            payloadLength: 0,
            requiredCapacity: 0,
            logs: [],
            droppedLogs: 0,
            instanceHandle: 0,
            snapshotVersion: 0,
            features: 0,
            hasWorldGenHook: false,
            hasBlockBreakHook: false
        };

        if (isCallOp(op)) {
            var body = decodeCallBody(bytes, bodyOffset, bodyLength, op, status);
            if (!body) return null;
            response.message = body.message;
            response.fuel = body.fuel;
            response.payloadOffset = body.payloadOffset;
            response.payloadLength = body.payloadLength;
            response.requiredCapacity = body.requiredCapacity;
            response.logs = body.logs;
            response.droppedLogs = body.droppedLogs;
            response.instanceHandle = body.instanceHandle;
            response.snapshotVersion = body.snapshotVersion;
            response.features = body.features;
            response.hasWorldGenHook = body.hasWorldGenHook;
            response.hasBlockBreakHook = body.hasBlockBreakHook;
            response.hasUseHook = body.hasUseHook;
            response.hasAiHook = body.hasAiHook;
            return response;
        }

        if (status === STATUS.Ok) {
            if (bodyLength !== 0) return null;
            return response;
        }

        if (bodyLength === 0 || bodyLength > MAX_DETAIL_BYTES) return null;
        var message = UTF8_DECODER.decode(bytes.subarray(bodyOffset, bodyOffset + bodyLength));
        if (message.length === 0) return null;
        response.message = message;
        return response;
    }

    // ---- emscripten runtime binding ---------------------------------------------------------

    /**
     * Current byte view of the module's linear memory.
     *
     * `module.HEAPU8` is re-read on every access, never cached: an emscripten heap grow replaces
     * the view, and a stale view silently writes into a detached buffer. The fallbacks exist
     * because the heap view is not part of the C ABI, so a differently flagged build may expose
     * `HEAP8` or `wasmMemory` instead.
     */
    function heapView(module) {
        if (!module) return null;
        if (module.HEAPU8 && typeof module.HEAPU8.set === "function") return module.HEAPU8;
        if (module.HEAP8 && module.HEAP8.buffer) {
            return new Uint8Array(module.HEAP8.buffer, module.HEAP8.byteOffset, module.HEAP8.byteLength);
        }
        if (module.wasmMemory && module.wasmMemory.buffer) {
            return new Uint8Array(module.wasmMemory.buffer);
        }
        return null;
    }

    /**
     * Resolves one native entry point. Emscripten exposes exported functions as `_name` on the
     * module; `cwrap` is accepted as a fallback, but it is not proof of existence by itself (it
     * returns a wrapper for unknown names and throws only when called), so `bindRuntime` proves
     * reachability with a real call before announcing `ready`.
     */
    function nativeFunction(module, name, signature) {
        if (!module) return null;
        var direct = module["_" + name];
        if (typeof direct === "function") return direct;
        if (typeof module.cwrap === "function") {
            try {
                var wrapped = module.cwrap(name, "number", signature);
                if (typeof wrapped === "function") return wrapped;
            } catch (error) {
                return null;
            }
        }
        return null;
    }

    /**
     * Resolves the 13 instance entry points. Only the direct `_name` export is accepted: they take
     * a `u64` handle, and a `cwrap` wrapper would coerce it through a JS number and corrupt the
     * generation half of the handle.
     */
    function resolveInstanceApi(module) {
        var api = {};
        for (var i = 0; i < INSTANCE_EXPORTS.length; i++) {
            var symbol = INSTANCE_EXPORTS[i][0];
            var property = INSTANCE_EXPORTS[i][1];
            var fn = module ? module["_" + symbol] : null;
            if (typeof fn !== "function") return { missing: symbol };
            api[property] = fn;
        }
        return { api: api };
    }

    /**
     * Proves the native ABI is really reachable before the worker may announce `ready`.
     *
     * `cwrap` returns a wrapper for a symbol the artifact never exported and only throws when the
     * wrapper is called, so binding alone is not proof. Every instance entry point is called once
     * with an invalid handle (or a null out-pointer) and must answer a failure status instead of
     * throwing or — worse — answering `Ok`. `sm_host_validate` is called once with an empty module
     * and a zeroed budget, which also proves the heap is writable. The statuses are checked, the
     * guest never runs.
     */
    function probeNativeAbi(module, validateFn, mallocFn, freeFn, codec, api) {
        var allocations = [];

        function allocate(size) {
            var pointer = mallocFn(size) >>> 0;
            if (!pointer) throw new Error("the emscripten heap refused a " + size + "-byte probe allocation");
            allocations.push(pointer);
            return pointer;
        }

        function expectFailure(label, call) {
            var status = call();
            if (status === STATUS.Ok) {
                throw new Error(label + " answered Ok for an invalid probe");
            }
            if (!isKnownStatus(status)) {
                throw new Error(label + " answered unknown status " + status);
            }
            return status;
        }

        try {
            var budgetPointer = allocate(codec.BUDGET_BYTES);
            var detailPointer = allocate(PROBE_DETAIL_BYTES);
            var lengthPointer = allocate(4);

            var heap = heapView(module);
            if (!heap) throw new Error("the emscripten module lost its heap view");
            heap.fill(0, budgetPointer, budgetPointer + codec.BUDGET_BYTES);
            new DataView(heap.buffer, heap.byteOffset + lengthPointer, 4).setUint32(0, 0, true);

            // Callability only: an empty module always fails preflight, but the probe must not
            // depend on which failure status the host chooses. An unknown code still means the
            // symbol is not the function this worker was compiled against.
            var validateProbe = validateFn(0, 0, budgetPointer, detailPointer, PROBE_DETAIL_BYTES, lengthPointer);
            if (!isKnownStatus(validateProbe)) {
                throw new Error("sm_host_validate answered unknown status " + validateProbe);
            }

            // A handle of 0 is never live: the host must answer InvalidHandle, not Ok.
            var statusStatus = expectFailure("sm_host_instance_status(0)", function () { return api.status(0n); });
            if (statusStatus !== STATUS.InvalidHandle) {
                throw new Error("sm_host_instance_status(0) answered " + statusName(statusStatus) + ", expected InvalidHandle");
            }
            var destroyStatus = expectFailure("sm_host_instance_destroy(0)", function () { return api.destroy(0n); });
            if (destroyStatus !== STATUS.InvalidHandle) {
                throw new Error("sm_host_instance_destroy(0) answered " + statusName(destroyStatus) + ", expected InvalidHandle");
            }

            expectFailure("sm_host_instance_last_fuel(0)", function () { return api.lastFuel(0n, 0); });
            expectFailure("sm_host_instance_check_alloc(0)", function () { return api.checkAlloc(0n, 1, 0, 0, 0); });
            expectFailure("sm_host_instance_take_log(0)", function () { return api.takeLog(0n, 0, 0, 0, 0, 0); });
            expectFailure("sm_host_instance_worldgen_available(0)", function () { return api.worldgenAvailable(0n, 0); });
            expectFailure("sm_host_instance_worldgen_features(0)", function () { return api.worldgenFeatures(0n, 0); });
            expectFailure("sm_host_instance_block_break_available(0)", function () { return api.blockBreakAvailable(0n, 0); });
            expectFailure("sm_host_instance_use_available(0)", function () { return api.useAvailable(0n, 0); });
            expectFailure("sm_host_instance_ai_available(0)", function () { return api.aiAvailable(0n, 0); });
            expectFailure("sm_host_instance_ai_call(null)", function () { return api.aiCall(0n, 0, 0, 0, 0, 0, 0, 0, 0); });
            expectFailure("sm_host_instance_create(null)", function () {
                return api.create(0, 0, 0, 0, 0, 0, 0, 0, 0);
            });
            expectFailure("sm_host_instance_worldgen_call(null)", function () {
                return api.worldgenCall(0n, 0, 0, 0, 0, 0, 0, 0, 0, 0);
            });
            expectFailure("sm_host_instance_block_break_call(null)", function () {
                return api.blockBreakCall(0n, 0, 0, 0, 0, 0, 0, 0);
            });
            expectFailure("sm_host_instance_use_call(null)", function () {
                return api.useCall(0n, 0, 0, 0, 0, 0, 0, 0);
            });
        } finally {
            for (var i = 0; i < allocations.length; i++) {
                try {
                    freeFn(allocations[i]);
                } catch (error) {
                    // Freeing is best effort; it must never mask the real outcome.
                }
            }
        }
    }

    /** A tracked allocator over one module's malloc/free, with a fresh heap read per access. */
    function createAllocator(module, mallocFn, freeFn) {
        var live = [];
        return {
            allocate: function (size) {
                if (size <= 0) return 0;
                var pointer = mallocFn(size) >>> 0;
                if (!pointer) throw new Error("the emscripten heap refused a " + size + "-byte allocation");
                live.push(pointer);
                return pointer;
            },
            heap: function () {
                var heap = heapView(module);
                if (!heap) throw new Error("the emscripten module lost its heap view");
                return heap;
            },
            release: function () {
                for (var i = 0; i < live.length; i++) {
                    try {
                        freeFn(live[i]);
                    } catch (error) {
                        // Freeing is best effort on both paths; never mask the real outcome.
                    }
                }
                live.length = 0;
            }
        };
    }

    function u32At(heap, pointer) {
        return new DataView(heap.buffer, heap.byteOffset + pointer, 4).getUint32(0, true);
    }

    function i32At(heap, pointer) {
        return new DataView(heap.buffer, heap.byteOffset + pointer, 4).getInt32(0, true);
    }

    function u64At(heap, pointer) {
        return new DataView(heap.buffer, heap.byteOffset + pointer, 8).getBigUint64(0, true);
    }

    function readDetail(heap, pointer, capacity, lengthPointer) {
        var declared = u32At(heap, lengthPointer);
        var length = Math.min(declared, capacity);
        if (length <= 0) return "";
        return UTF8_DECODER.decode(heap.subarray(pointer, pointer + length));
    }

    function writeWorldGenContext(heap, pointer, context) {
        var data = new DataView(heap.buffer, heap.byteOffset + pointer, WORLDGEN_CONTEXT_BYTES);
        data.setUint32(0, context.abiVersion >>> 0, true);
        data.setUint32(4, context.seed >>> 0, true);
        data.setInt32(8, context.chunkX | 0, true);
        data.setInt32(12, context.chunkY | 0, true);
        data.setUint32(16, context.passIndex >>> 0, true);
        data.setUint32(20, context.width >>> 0, true);
        data.setUint32(24, context.height >>> 0, true);
        data.setUint32(28, context.reserved0 >>> 0, true);
    }

    function writeUseContext(heap, pointer, context) {
        var data = new DataView(heap.buffer, heap.byteOffset + pointer, USE_CONTEXT_BYTES);
        data.setUint32(0, context.abiVersion >>> 0, true);
        data.setUint32(4, context.seed >>> 0, true);
        data.setInt32(8, context.worldX | 0, true);
        data.setInt32(12, context.worldY | 0, true);
        data.setUint32(16, context.blockHandle >>> 0, true);
        data.setUint32(20, context.layer >>> 0, true);
        data.setUint32(24, context.itemHandle >>> 0, true);
        data.setUint32(28, context.itemCount >>> 0, true);
    }

    function writeBlockBreakContext(heap, pointer, context) {
        var data = new DataView(heap.buffer, heap.byteOffset + pointer, BLOCK_BREAK_CONTEXT_BYTES);
        data.setUint32(0, context.abiVersion >>> 0, true);
        data.setUint32(4, context.seed >>> 0, true);
        data.setInt32(8, context.worldX | 0, true);
        data.setInt32(12, context.worldY | 0, true);
        data.setUint32(16, context.blockHandle >>> 0, true);
        data.setUint32(20, context.layer >>> 0, true);
    }

    /**
     * Builds the runtime over a fully probed emscripten module.
     *
     * Every method copies its result out of the heap before releasing the allocations: an
     * emscripten grow replaces `HEAPU8`, so a view kept past the next `malloc` would read detached
     * memory. Statuses are forwarded unchanged; only protocol violations become thrown errors,
     * which the dispatcher answers with Panic.
     */
    function createRuntime(module, parts) {
        var api = parts.api;
        var mallocFn = parts.mallocFn;
        var freeFn = parts.freeFn;
        var detailCap = parts.detailCap;
        var codec = parts.codec;
        var snapshotVersion = parts.snapshotVersion;

        function allocator() {
            return createAllocator(module, mallocFn, freeFn);
        }

        function readFuel(handle) {
            var a = allocator();
            try {
                var pointer = a.allocate(8);
                var status = api.lastFuel(handle, pointer);
                if (status !== STATUS.Ok) {
                    throw nativeError(status, defaultStatusMessage("sm_host_instance_last_fuel", status));
                }
                return u64At(a.heap(), pointer);
            } finally {
                a.release();
            }
        }

        function readFlag(entryPoint, fn, handle) {
            var a = allocator();
            try {
                var pointer = a.allocate(4);
                var status = fn(handle, pointer);
                if (status !== STATUS.Ok) throw nativeError(status, defaultStatusMessage(entryPoint, status));
                var value = u32At(a.heap(), pointer);
                if (value > 1) throw new Error(entryPoint + " reported " + value + ", expected 0 or 1");
                return value === 1;
            } finally {
                a.release();
            }
        }

        function readFeatures(handle) {
            var a = allocator();
            try {
                var pointer = a.allocate(4);
                var status = api.worldgenFeatures(handle, pointer);
                if (status !== STATUS.Ok) {
                    throw nativeError(status, defaultStatusMessage("sm_host_instance_worldgen_features", status));
                }
                var features = u32At(a.heap(), pointer);
                if (features > KNOWN_WORLDGEN_FEATURES) {
                    throw new Error("sm_host_instance_worldgen_features reported unknown bits 0x" + features.toString(16));
                }
                return features;
            } finally {
                a.release();
            }
        }

        /**
         * Pops up to MAX_LOG_ENTRIES_PER_RESPONSE guest log lines. The native queue is cumulative
         * for `dropped`; entries beyond the per-response cap stay queued for the next call.
         */
        function drainLogs(handle) {
            var a = allocator();
            try {
                var levelPointer = a.allocate(4);
                var bufferPointer = a.allocate(MAX_LOG_MESSAGE_BYTES);
                var lengthPointer = a.allocate(4);
                var droppedPointer = a.allocate(4);
                var logs = [];
                var dropped = 0;
                var workerDropped = 0;

                for (var i = 0; i < MAX_LOG_ENTRIES_PER_RESPONSE; i++) {
                    var heap = a.heap();
                    new DataView(heap.buffer, heap.byteOffset + lengthPointer, 4).setUint32(0, 0, true);
                    new DataView(heap.buffer, heap.byteOffset + droppedPointer, 4).setUint32(0, 0, true);

                    var code = api.takeLog(handle, levelPointer, bufferPointer, MAX_LOG_MESSAGE_BYTES, lengthPointer, droppedPointer);
                    heap = a.heap();
                    dropped = u32At(heap, droppedPointer);

                    if (code === STATUS.NoData) break;
                    if (code === STATUS.BufferTooSmall) {
                        // Unreachable while the native cap is <= MAX_LOG_MESSAGE_BYTES. The entry
                        // stays queued; count it instead of looping forever on it.
                        workerDropped++;
                        break;
                    }
                    if (code !== STATUS.Ok) {
                        throw nativeError(code, defaultStatusMessage("sm_host_instance_take_log", code));
                    }

                    var length = u32At(heap, lengthPointer);
                    if (length > MAX_LOG_MESSAGE_BYTES) {
                        throw new Error("sm_host_instance_take_log reported " + length + " bytes into a " + MAX_LOG_MESSAGE_BYTES + "-byte buffer");
                    }
                    var level = i32At(heap, levelPointer);
                    if (level < 0 || level > 3) {
                        workerDropped++;
                        continue;
                    }
                    if (length === 0) {
                        workerDropped++;
                        continue;
                    }
                    var line = UTF8_DECODER.decode(heap.subarray(bufferPointer, bufferPointer + length));
                    if (line.length === 0) {
                        workerDropped++;
                        continue;
                    }
                    logs.push({ level: level, message: line });
                }

                return { logs: logs, droppedLogs: (dropped + workerDropped) >>> 0 };
            } finally {
                a.release();
            }
        }

        function drainLogsBestEffort(handle) {
            try {
                return drainLogs(handle);
            } catch (error) {
                return { logs: [], droppedLogs: 0 };
            }
        }

        function readFuelBestEffort(handle) {
            try {
                return readFuel(handle);
            } catch (error) {
                return 0n;
            }
        }

        function validate(moduleBytes, budget) {
            var bytes = view(moduleBytes);
            if (!bytes) throw new TypeError("validate(moduleBytes, budget): moduleBytes must be a byte array.");
            if (bytes.length === 0) throw new RangeError("validate(moduleBytes, budget): moduleBytes must not be empty.");

            var budgetBytes;
            try {
                budgetBytes = codec.encodeBudget(budget);
            } catch (error) {
                throw new RangeError("validate(moduleBytes, budget): the budget is not encodable: " + messageOf(error));
            }

            var a = allocator();
            try {
                var modulePointer = a.allocate(bytes.length);
                var budgetPointer = a.allocate(budgetBytes.length);
                var detailPointer = a.allocate(detailCap);
                var lengthPointer = a.allocate(4);

                var heap = a.heap();
                heap.set(bytes, modulePointer);
                heap = a.heap();
                heap.set(budgetBytes, budgetPointer);
                heap = a.heap();
                new DataView(heap.buffer, heap.byteOffset + lengthPointer, 4).setUint32(0, 0, true);

                var status = parts.validateFn(
                    modulePointer,
                    bytes.length,
                    budgetPointer,
                    detailPointer,
                    detailCap,
                    lengthPointer);

                heap = a.heap();
                var message = readDetail(heap, detailPointer, detailCap, lengthPointer);
                return { status: status, message: message };
            } finally {
                a.release();
            }
        }

        function create(moduleBytes, budget, catalogBytes) {
            var bytes = view(moduleBytes);
            if (!bytes || bytes.length === 0) {
                throw new TypeError("create(moduleBytes, budget, catalog): a module is required.");
            }
            var budgetBytes = codec.encodeBudget(budget);
            var catalog = catalogBytes === undefined || catalogBytes === null ? EMPTY_BYTES : view(catalogBytes);
            if (!catalog) throw new TypeError("create(moduleBytes, budget, catalog): catalog must be a byte array.");

            var a = allocator();
            try {
                var modulePointer = a.allocate(bytes.length);
                var budgetPointer = a.allocate(budgetBytes.length);
                var catalogPointer = a.allocate(catalog.length);
                var handlePointer = a.allocate(8);
                var detailPointer = a.allocate(detailCap);
                var lengthPointer = a.allocate(4);

                var heap = a.heap();
                heap.set(bytes, modulePointer);
                heap = a.heap();
                heap.set(budgetBytes, budgetPointer);
                if (catalog.length > 0) {
                    heap = a.heap();
                    heap.set(catalog, catalogPointer);
                }
                heap = a.heap();
                new DataView(heap.buffer, heap.byteOffset + handlePointer, 8).setBigUint64(0, 0n, true);
                new DataView(heap.buffer, heap.byteOffset + lengthPointer, 4).setUint32(0, 0, true);

                var status = api.create(
                    modulePointer,
                    bytes.length,
                    budgetPointer,
                    catalogPointer,
                    catalog.length,
                    handlePointer,
                    detailPointer,
                    detailCap,
                    lengthPointer);

                heap = a.heap();
                var message = readDetail(heap, detailPointer, detailCap, lengthPointer);
                if (status !== STATUS.Ok) {
                    if (!isKnownStatus(status)) throw new Error("sm_host_instance_create returned unknown status " + status);
                    return {
                        status: status,
                        message: message || defaultStatusMessage("sm_host_instance_create", status)
                    };
                }

                var handle = u64At(heap, handlePointer);
                if (handle === 0n) {
                    throw new Error("sm_host_instance_create answered Ok without an instance handle");
                }

                try {
                    var fuel = readFuel(handle);
                    var drained = drainLogs(handle);
                    var hasWorldGenHook = readFlag("sm_host_instance_worldgen_available", api.worldgenAvailable, handle);
                    var features = readFeatures(handle);
                    var hasBlockBreakHook = readFlag("sm_host_instance_block_break_available", api.blockBreakAvailable, handle);
                    var hasUseHook = readFlag("sm_host_instance_use_available", api.useAvailable, handle);
                    var hasAiHook = readFlag("sm_host_instance_ai_available", api.aiAvailable, handle);
                    return {
                        status: STATUS.Ok,
                        message: "",
                        instanceHandle: handle,
                        snapshotVersion: snapshotVersion === null || snapshotVersion === undefined ? 0 : snapshotVersion,
                        features: features,
                        hasWorldGenHook: hasWorldGenHook,
                        hasBlockBreakHook: hasBlockBreakHook,
                        hasUseHook: hasUseHook,
                        hasAiHook: hasAiHook,
                        fuel: fuel,
                        logs: drained.logs,
                        droppedLogs: drained.droppedLogs
                    };
                } catch (error) {
                    // Atomic create: an instance the worker cannot describe is destroyed, never
                    // leaked into the registry with nobody holding its handle.
                    try {
                        api.destroy(handle);
                    } catch (ignored) {
                        // Best effort; the original failure is the one that matters.
                    }
                    throw error;
                }
            } finally {
                a.release();
            }
        }

        function destroy(handle) {
            // Logs must be popped before the native slot is released: `remove` clears the queue.
            var drained = drainLogsBestEffort(handle);
            var status = api.destroy(handle);
            if (!isKnownStatus(status)) throw new Error("sm_host_instance_destroy returned unknown status " + status);
            return {
                status: status,
                message: status === STATUS.Ok ? "" : defaultStatusMessage("sm_host_instance_destroy", status),
                fuel: 0n,
                logs: drained.logs,
                droppedLogs: drained.droppedLogs
            };
        }

        function runGuestCall(entryPoint, handle, outputPointer, capacity, outLengthPointer, detailPointer, lengthPointer, call) {
            var status = call();
            var a = allocator();
            try {
                var heap = a.heap();
                var written = u32At(heap, outLengthPointer);
                var message = readDetail(heap, detailPointer, detailCap, lengthPointer);
                var output = EMPTY_BYTES;

                if (status === STATUS.Ok) {
                    if (written > capacity) {
                        throw new Error(entryPoint + " reported " + written + " bytes into a " + capacity + "-byte buffer");
                    }
                    if (written > 0) output = heap.slice(outputPointer, outputPointer + written);
                } else if (status === STATUS.BufferTooSmall) {
                    if (written <= capacity) {
                        throw new Error(entryPoint + " reported an invalid required capacity " + written + " for a " + capacity + "-byte buffer");
                    }
                } else if (!isKnownStatus(status)) {
                    throw new Error(entryPoint + " returned unknown status " + status);
                }

                var drained = drainLogsBestEffort(handle);
                var fuel = readFuelBestEffort(handle);
                return {
                    status: status,
                    message: status === STATUS.Ok ? "" : (message || defaultStatusMessage(entryPoint, status)),
                    fuel: fuel,
                    output: output,
                    requiredCapacity: status === STATUS.BufferTooSmall ? written : 0,
                    logs: drained.logs,
                    droppedLogs: drained.droppedLogs
                };
            } finally {
                a.release();
            }
        }

        function worldGen(handle, context, snapshot, capacity) {
            var snapshotBytes = view(snapshot);
            if (!snapshotBytes || snapshotBytes.length === 0) {
                throw new TypeError("worldGen(handle, context, snapshot, capacity): a snapshot is required.");
            }
            if (!Number.isInteger(capacity) || capacity <= 0 || capacity > MAX_PAYLOAD_BYTES) {
                throw new RangeError("worldGen(handle, context, snapshot, capacity): capacity must be 1.." + MAX_PAYLOAD_BYTES + ".");
            }

            var a = allocator();
            try {
                var contextPointer = a.allocate(WORLDGEN_CONTEXT_BYTES);
                var snapshotPointer = a.allocate(snapshotBytes.length);
                var outputPointer = a.allocate(capacity);
                var outLengthPointer = a.allocate(4);
                var detailPointer = a.allocate(detailCap);
                var lengthPointer = a.allocate(4);

                var heap = a.heap();
                writeWorldGenContext(heap, contextPointer, context);
                heap = a.heap();
                heap.set(snapshotBytes, snapshotPointer);
                heap = a.heap();
                new DataView(heap.buffer, heap.byteOffset + outLengthPointer, 4).setUint32(0, 0, true);
                new DataView(heap.buffer, heap.byteOffset + lengthPointer, 4).setUint32(0, 0, true);

                return runGuestCall(
                    "sm_host_instance_worldgen_call",
                    handle,
                    outputPointer,
                    capacity,
                    outLengthPointer,
                    detailPointer,
                    lengthPointer,
                    function () {
                        return api.worldgenCall(
                            handle,
                            contextPointer,
                            snapshotPointer,
                            snapshotBytes.length,
                            outputPointer,
                            capacity,
                            outLengthPointer,
                            detailPointer,
                            detailCap,
                            lengthPointer);
                    });
            } finally {
                a.release();
            }
        }

        function blockBreak(handle, context, capacity) {
            if (!Number.isInteger(capacity) || capacity <= 0 || capacity > MAX_PAYLOAD_BYTES) {
                throw new RangeError("blockBreak(handle, context, capacity): capacity must be 1.." + MAX_PAYLOAD_BYTES + ".");
            }

            var a = allocator();
            try {
                var contextPointer = a.allocate(BLOCK_BREAK_CONTEXT_BYTES);
                var outputPointer = a.allocate(capacity);
                var outLengthPointer = a.allocate(4);
                var detailPointer = a.allocate(detailCap);
                var lengthPointer = a.allocate(4);

                var heap = a.heap();
                writeBlockBreakContext(heap, contextPointer, context);
                heap = a.heap();
                new DataView(heap.buffer, heap.byteOffset + outLengthPointer, 4).setUint32(0, 0, true);
                new DataView(heap.buffer, heap.byteOffset + lengthPointer, 4).setUint32(0, 0, true);

                return runGuestCall(
                    "sm_host_instance_block_break_call",
                    handle,
                    outputPointer,
                    capacity,
                    outLengthPointer,
                    detailPointer,
                    lengthPointer,
                    function () {
                        return api.blockBreakCall(
                            handle,
                            contextPointer,
                            outputPointer,
                            capacity,
                            outLengthPointer,
                            detailPointer,
                            detailCap,
                            lengthPointer);
                    });
            } finally {
                a.release();
            }
        }

        /**
         * Runs one item-use hook call. The capacity ceiling is the SMGO envelope (MAX_USE_OUTPUT_BYTES),
         * not the generic payload ceiling: the managed decoder only accepts one bounded record list, so a
         * larger buffer would be an output nobody can read.
         */
        function use(handle, context, capacity) {
            if (!Number.isInteger(capacity) || capacity <= 0 || capacity > MAX_USE_OUTPUT_BYTES) {
                throw new RangeError("use(handle, context, capacity): capacity must be 1.." + MAX_USE_OUTPUT_BYTES + ".");
            }

            var a = allocator();
            try {
                var contextPointer = a.allocate(USE_CONTEXT_BYTES);
                var outputPointer = a.allocate(capacity);
                var outLengthPointer = a.allocate(4);
                var detailPointer = a.allocate(detailCap);
                var lengthPointer = a.allocate(4);

                var heap = a.heap();
                writeUseContext(heap, contextPointer, context);
                heap = a.heap();
                new DataView(heap.buffer, heap.byteOffset + outLengthPointer, 4).setUint32(0, 0, true);
                new DataView(heap.buffer, heap.byteOffset + lengthPointer, 4).setUint32(0, 0, true);

                return runGuestCall(
                    "sm_host_instance_use_call",
                    handle,
                    outputPointer,
                    capacity,
                    outLengthPointer,
                    detailPointer,
                    lengthPointer,
                    function () {
                        return api.useCall(
                            handle,
                            contextPointer,
                            outputPointer,
                            capacity,
                            outLengthPointer,
                            detailPointer,
                            detailCap,
                            lengthPointer);
                    });
            } finally {
                a.release();
            }
        }

        function ai(handle, input, capacity) {
            var bytes = view(input);
            if (!bytes || !bytes.length || bytes.length > MAX_AI_INPUT_BYTES || !Number.isInteger(capacity) || capacity <= 0 || capacity > MAX_AI_OUTPUT_BYTES)
                throw new RangeError("Invalid AI input length or capacity.");
            var a = allocator();
            try {
                var inputPointer = a.allocate(bytes.length), outputPointer = a.allocate(capacity);
                var outLengthPointer = a.allocate(4), detailPointer = a.allocate(detailCap), lengthPointer = a.allocate(4);
                var heap = a.heap();
                heap.set(bytes, inputPointer);
                new DataView(heap.buffer, heap.byteOffset + outLengthPointer, 4).setUint32(0, 0, true);
                new DataView(heap.buffer, heap.byteOffset + lengthPointer, 4).setUint32(0, 0, true);
                return runGuestCall("sm_host_instance_ai_call", handle, outputPointer, capacity, outLengthPointer,
                    detailPointer, lengthPointer, function () {
                        return api.aiCall(handle, inputPointer, bytes.length, outputPointer, capacity,
                            outLengthPointer, detailPointer, detailCap, lengthPointer);
                    });
            } finally { a.release(); }
        }

        function logs(handle) {
            // Uniform with create/destroy/worldGen/blockBreak: a native refusal is a status, not a
            // throw. The wire dispatcher then retires the worker id on InvalidHandle, exactly as it
            // does for a guest call.
            var drained;
            try {
                drained = drainLogs(handle);
            } catch (error) {
                return {
                    status: failureStatusOf(error),
                    message: messageOf(error),
                    fuel: 0n,
                    output: EMPTY_BYTES,
                    logs: [],
                    droppedLogs: 0
                };
            }

            return {
                status: STATUS.Ok,
                message: "",
                fuel: 0n,
                output: EMPTY_BYTES,
                logs: drained.logs,
                droppedLogs: drained.droppedLogs
            };
        }

        return {
            validate: validate,
            create: create,
            destroy: destroy,
            worldGen: worldGen,
            blockBreak: blockBreak,
            use: use,
            ai: ai,
            logs: logs,
            abiVersion: parts.abiVersion,
            snapshotVersion: snapshotVersion
        };
    }

    /**
     * Binds a resolved emscripten Module to the worker's runtime contract.
     *
     * Returns `{ runtime, detail }`. `runtime` is null for every artifact problem (no module, no
     * ABI, ABI mismatch, no heap, missing entry points, a probe that throws) with a non-empty
     * `detail` the worker can put in `unavailable`. It never returns a runtime whose `validate`
     * could answer `Ok` without a real host call, and never one with a missing operation.
     */
    // Trusted, fixed ABI1 probe fixture. Source and byte provenance: tests/fixtures/capacity-trap-hooks.wat.
    // Never load probe code from mod content or the network.
    function probeStartupCapacity(m) {
        var encoded = "AGFzbQEAAAABLQZgAAF/YAF/AX9gAn9/AGAGf39/f39/AX9gBX9/f39/AX9gB39/f39/f38BfwMIBwAAAQIDBAUFBAEBAQIHcQgGbWVtb3J5AgAOc21fYWJpX3ZlcnNpb24AAAdzbV9pbml0AAEIc21fYWxsb2MAAgdzbV9mcmVlAAMUc21fd29ybGRnZW5fZ2VuZXJhdGUABBFzbV9vbl9ibG9ja19icmVhawAFCXNtX29uX3VzZQAGCiMHBABBAQsEAEEACwUAQYAICwIACwQAAAELBAAAAQsEAAABCw==";
        var raw = typeof atob === "function" ? atob(encoded) : Buffer.from(encoded, "base64").toString("binary");
        var guest = Uint8Array.from(raw, function (c) { return c.charCodeAt(0); });
        const report = { fixtureSha256: "embedded-trap-hooks", create: null,
            handleNonzero: false, hooks: [], destroy: null, ok: false, error: null };
        const allocations = [];
        let handle = 0n, hp = 0;
        const alloc = n => { const p = m._malloc(n); if (!p) throw Error(`malloc(${n}) failed`); allocations.push(p); return p; };
        const view = () => new DataView(m.HEAPU8.buffer, m.HEAPU8.byteOffset, m.HEAPU8.byteLength);
        const words = (p, values) => values.forEach((v, i) => view().setUint32(p + 4 * i, v, true));
        try {
            const wasm = alloc(guest.length), budget = alloc(56), catalog = alloc(36); hp = alloc(8);
            view().setBigUint64(hp, 0n, true);
            const error = alloc(1024), errorLen = alloc(4), outLen = alloc(4), available = alloc(4);
            const world = alloc(32), breakCtx = alloc(24), useCtx = alloc(32), snapshot = alloc(28);
            const output = alloc(32879);
            m.HEAPU8.set(guest, wasm);
            const entries = [[1, "survmine:stone"], [2, "survmine:coal"]];
            let pos = catalog;
            for (const [kind, id] of entries) {
                const b = new TextEncoder().encode(id); m.HEAPU8[pos++] = kind; view().setUint16(pos, b.length, true); pos += 2;
                m.HEAPU8.set(b, pos); pos += b.length;
            }
            words(budget, [1, 4194304]);
            for (const [offset, value] of [[8, 67108864n], [16, 100000000n], [24, 2000000n], [32, 1000000n]]) view().setBigUint64(budget + offset, value, true);
            words(budget + 40, [10000, 256, 1024, 0]);
            words(world, [1, 7, 0, 0, 0, 1, 1, 0]);
            words(breakCtx, [1, 7, 0, 0, 1, 0]);
            words(useCtx, [1, 7, 0, 0, 1, 0, 0x02000001, 5]);
            m.HEAPU8.fill(0, snapshot, snapshot + 28);
            m.HEAPU8.set(new TextEncoder().encode("SMWS"), snapshot); view().setUint16(snapshot + 4, 2, true);
            report.create = m._sm_host_instance_create(wasm, guest.length, budget, catalog, pos - catalog, hp, error, 1024, errorLen);
            handle = view().getBigUint64(hp, true); report.handleNonzero = handle !== 0n;
            if (report.create !== 0 || !handle) throw Error(`create failed status=${report.create}`);
            for (const [name, context, required] of [["worldgen", world, 32880], ["block_break", breakCtx, 132], ["use", useCtx, 784]]) {
                view().setUint32(available, 0, true);
                const availabilityStatus = m[`_sm_host_instance_${name}_available`](handle, available);
                const isAvailable = view().getUint32(available, true);
                const cap = required - 1;
                m.HEAPU8.fill(0xa5, output, output + cap);
                view().setUint32(outLen, 0xdeadbeef, true);
                const args = name === "worldgen" ? [handle, context, snapshot, 28, output, cap, outLen, error, 1024, errorLen]
                    : [handle, context, output, cap, outLen, error, 1024, errorLen];
                const status = m[`_sm_host_instance_${name}_call`](...args);
                const length = view().getUint32(outLen, true);
                const untouched = m.HEAPU8.subarray(output, output + cap).every(x => x === 0xa5);
                const alive = m._sm_host_instance_status(handle);
                report.hooks.push({ name, availabilityStatus, available: isAvailable, status, required: length, expected: required, untouched, alive });
            }
        } catch (e) { report.error = String(e && e.message || e); }
        finally {
            if (!handle && hp) { try { handle = view().getBigUint64(hp, true); } catch (_) {} }
            if (handle) { try { report.destroy = m._sm_host_instance_destroy(handle); } catch (e) { report.error = `destroy: ${e.message}`; } }
            for (const p of allocations.reverse()) {
                try { m._free(p); } catch (e) { report.error = "free: " + String(e && e.message || e); }
            }
        }
        report.ok = !report.error && report.create === 0 && report.handleNonzero && report.destroy === 0 && report.hooks.length === 3 &&
            report.hooks.every(h => h.availabilityStatus === 0 && h.available === 1 && h.status === 12 && h.required === h.expected && h.untouched && h.alive === 0);
        return report;
    }

    function bindRuntime(module, options) {
        var settings = options || {};
        var expectedAbiVersion = settings.expectedAbiVersion === undefined ? ABI_VERSION : settings.expectedAbiVersion;
        var detailCap = settings.detailCap === undefined ? MAX_DETAIL_BYTES : settings.detailCap;
        var codec = settings.codec || { encodeBudget: encodeBudget, BUDGET_BYTES: BUDGET_BYTES };

        if (!module) {
            return { runtime: null, detail: "the artifact produced no emscripten module" };
        }
        if (typeof module.cwrap !== "function" && typeof module._sm_host_validate !== "function") {
            return { runtime: null, detail: "the emscripten module exposes neither cwrap nor the sm_host_* ABI" };
        }
        if (!heapView(module)) {
            return {
                runtime: null,
                detail: "the emscripten module exposes no heap view (HEAPU8/HEAP8/wasmMemory); "
                    + "rebuild the artifact with -sEXPORTED_RUNTIME_METHODS=...,HEAPU8"
            };
        }

        var abiVersionFn = nativeFunction(module, "sm_host_abi_version", []);
        if (!abiVersionFn) {
            return { runtime: null, detail: "the emscripten module does not export sm_host_abi_version" };
        }

        var abiVersion;
        try {
            abiVersion = abiVersionFn();
        } catch (error) {
            return { runtime: null, detail: "sm_host_abi_version could not be called: " + messageOf(error) };
        }
        if (abiVersion !== expectedAbiVersion) {
            return {
                runtime: null,
                detail: "artifact ABI " + abiVersion + " does not match the expected ABI " + expectedAbiVersion
            };
        }

        var snapshotVersion = null;
        var snapshotVersionFn = nativeFunction(module, "sm_host_snapshot_version", []);
        if (!snapshotVersionFn) {
            return { runtime: null, detail: "the emscripten module does not export sm_host_snapshot_version" };
        }
        try {
            snapshotVersion = snapshotVersionFn();
        } catch (error) {
            return { runtime: null, detail: "sm_host_snapshot_version could not be called: " + messageOf(error) };
        }
        if (typeof snapshotVersion !== "number" || !isFinite(snapshotVersion)) {
            return { runtime: null, detail: "sm_host_snapshot_version returned " + snapshotVersion + ", expected a version number" };
        }

        var validateFn = nativeFunction(module, "sm_host_validate",
            ["number", "number", "number", "number", "number", "number"]);
        var mallocFn = nativeFunction(module, "malloc", ["number"]);
        var freeFn = nativeFunction(module, "free", ["number"]);
        if (!validateFn || !mallocFn || !freeFn) {
            return {
                runtime: null,
                detail: "the emscripten module does not export the sm_host_validate/malloc/free ABI"
            };
        }

        // `cwrap` hands back a wrapper for a symbol that was never exported, so the allocator is
        // proven with a real round-trip before it is used for anything else.
        try {
            var allocatorProbe = mallocFn(8) >>> 0;
            if (!allocatorProbe) throw new Error("malloc(8) returned a null pointer");
            freeFn(allocatorProbe);
        } catch (error) {
            return { runtime: null, detail: "malloc/free are not callable: " + messageOf(error) };
        }

        var resolved = resolveInstanceApi(module);
        if (resolved.missing) {
            return {
                runtime: null,
                detail: "the emscripten module does not export " + resolved.missing
                    + "; the WebGL worker needs all 16 sm_host_* entry points of ABI v" + expectedAbiVersion
            };
        }

        try {
            probeNativeAbi(module, validateFn, mallocFn, freeFn, codec, resolved.api);
        } catch (error) {
            return {
                runtime: null,
                detail: "the sm_host_* ABI is not callable: " + messageOf(error)
            };
        }

        try {
            var capacity = probeStartupCapacity(module);
            if (!capacity.ok) return { runtime: null, detail: "capacity semantic probe failed: " + JSON.stringify(capacity) };
        } catch (error) {
            return { runtime: null, detail: "capacity semantic probe failed: " + messageOf(error) };
        }

        return {
            runtime: createRuntime(module, {
                api: resolved.api,
                validateFn: validateFn,
                mallocFn: mallocFn,
                freeFn: freeFn,
                detailCap: detailCap,
                codec: codec,
                abiVersion: abiVersion,
                snapshotVersion: snapshotVersion
            }),
            detail: "the emscripten artifact was bound (ABI " + abiVersion
                + (snapshotVersion === null ? "" : ", snapshot " + snapshotVersion) + ")"
        };
    }

    /**
     * Synchronous compatibility wrapper: binds an already-resolved Module and returns the runtime,
     * or null when the module cannot serve requests. Used by the Node tests and by callers that
     * already awaited the factory themselves.
     */
    function createEmscriptenRuntime(module, options) {
        return bindRuntime(module, options).runtime;
    }

    // ---- asynchronous artifact resolution ---------------------------------------------------

    function unresolved(detail, extra) {
        var result = { runtime: null, module: null, detail: detail, factoryReturnedPromise: false };
        if (extra) {
            Object.keys(extra).forEach(function (key) {
                result[key] = extra[key];
            });
        }
        return result;
    }

    /**
     * Resolves an emscripten runtime from a MODULARIZE factory or a classic module.
     *
     *   await resolveEmscriptenRuntime({ factory, module, locateFile, expectedAbiVersion, codec })
     *     -> { runtime, module, detail, factoryReturnedPromise }
     *
     * Artifact problems are returned as data (`runtime: null` + `detail`); only programmer errors
     * (a non-function `factory`) throw.
     */
    async function resolveEmscriptenRuntime(options) {
        var settings = options || {};
        var codec = settings.codec || { encodeBudget: encodeBudget, BUDGET_BYTES: BUDGET_BYTES };

        if (settings.factory !== undefined && typeof settings.factory !== "function") {
            throw new TypeError("resolveEmscriptenRuntime: options.factory must be a function when provided.");
        }

        if (settings.factory === undefined && settings.module) {
            var boundDirect = bindRuntime(settings.module, {
                expectedAbiVersion: settings.expectedAbiVersion,
                detailCap: settings.detailCap,
                codec: codec
            });
            return boundDirect.runtime
                ? {
                    runtime: boundDirect.runtime,
                    module: settings.module,
                    detail: boundDirect.detail,
                    factoryReturnedPromise: false
                }
                : unresolved(boundDirect.detail, { module: settings.module });
        }

        var factory = settings.factory;
        if (factory === undefined && typeof settings.loadFactory === "function") {
            try {
                factory = await settings.loadFactory();
            } catch (error) {
                return unresolved("the artifact could not be loaded: " + messageOf(error));
            }
        }

        if (typeof factory !== "function") {
            return unresolved("the artifact did not export an emscripten factory (MODULARIZE)");
        }

        var factoryArguments = settings.factoryArguments || {};
        if (settings.locateFile && typeof settings.locateFile === "function" && !factoryArguments.locateFile) {
            factoryArguments.locateFile = settings.locateFile;
        }

        var returned;
        try {
            returned = factory(factoryArguments);
        } catch (error) {
            return unresolved("the emscripten factory threw while starting: " + messageOf(error));
        }

        var factoryReturnedPromise = !!returned && typeof returned.then === "function";

        var module;
        try {
            module = await returned;
        } catch (error) {
            return unresolved("the emscripten factory rejected: " + messageOf(error), { factoryReturnedPromise: factoryReturnedPromise });
        }

        var bound = bindRuntime(module, {
            expectedAbiVersion: settings.expectedAbiVersion,
            detailCap: settings.detailCap,
            codec: codec
        });

        if (!bound.runtime) {
            return unresolved(bound.detail, { module: module || null, factoryReturnedPromise: factoryReturnedPromise });
        }

        return {
            runtime: bound.runtime,
            module: module,
            detail: bound.detail,
            factoryReturnedPromise: factoryReturnedPromise
        };
    }

    /**
     * Reads whatever the artifact defined on the worker global.
     *
     * A MODULARIZE artifact defines a factory under its `-sEXPORT_NAME`; a classic artifact
     * defines an already-built `Module`. Nothing here assumes a particular global exists.
     */
    function readArtifactExport(scope) {
        if (!scope) return null;
        for (var i = 0; i < FACTORY_GLOBAL_NAMES.length; i++) {
            var name = FACTORY_GLOBAL_NAMES[i];
            if (typeof scope[name] === "function") return { factory: scope[name], name: name };
        }
        if (typeof scope.Module === "function") return { factory: scope.Module, name: "Module" };
        if (scope.Module && typeof scope.Module === "object") return { module: scope.Module, name: "Module" };
        return null;
    }

    /** Resolves `name` against the worker script URL so the `.wasm` is found next to the artifact. */
    function resolveAgainstWorker(scope, name) {
        var base = scope && scope.location && scope.location.href;
        if (!base) return name;
        try {
            return new URL(name, base).href;
        } catch (error) {
            return name;
        }
    }

    /**
     * `locateFile` for the emscripten factory. A Worker's own `scriptDirectory` is the worker URL,
     * which is not necessarily where the artifact lives; resolving against the artifact URL keeps
     * the `.wasm` half next to the `.js` half.
     */
    function createLocateFile(artifactUrl) {
        return function locateFile(path) {
            try {
                return new URL(path, artifactUrl).href;
            } catch (error) {
                return path;
            }
        };
    }

    /**
     * `importScripts` every candidate artifact name until one exposes a factory or a module.
     * Failures are collected rather than thrown so the `unavailable` detail names every file that
     * was tried — a filename mismatch is then visible instead of looking like a missing runtime.
     */
    function loadArtifactFromScope(scope, urls) {
        var failures = [];

        for (var i = 0; i < urls.length; i++) {
            var name = urls[i];
            try {
                if (typeof scope.importScripts !== "function") {
                    throw new Error("importScripts is not available in this scope");
                }
                scope.importScripts(name);
            } catch (error) {
                failures.push(name + ": " + messageOf(error));
                continue;
            }

            var exposed = readArtifactExport(scope);
            if (!exposed) {
                failures.push(name + ": loaded but exposed neither "
                    + FACTORY_GLOBAL_NAMES.join(" nor ") + " nor Module");
                continue;
            }

            return {
                factory: exposed.factory,
                module: exposed.module,
                name: name,
                exportName: exposed.name,
                artifactUrl: resolveAgainstWorker(scope, name),
                failures: failures
            };
        }

        return { failures: failures, urls: urls };
    }

    /**
     * Worker-scope resolution: load the artifact, then either bind a classic module or await the
     * MODULARIZE factory. Never throws for an artifact problem.
     */
    async function resolveFromWorkerScope(scope, settings) {
        var urls = settings.artifactUrls
            || (settings.artifactUrl ? [settings.artifactUrl] : DEFAULT_ARTIFACT_URLS);
        if (!Array.isArray(urls) || urls.length === 0) {
            throw new TypeError("artifactUrls must be a non-empty array of file names or URLs.");
        }

        var loaded = loadArtifactFromScope(scope, urls);

        if (loaded.module) {
            var bound = bindRuntime(loaded.module, {
                expectedAbiVersion: settings.expectedAbiVersion,
                codec: settings.codec
            });
            var moduleDetail = loaded.name + " (" + loaded.exportName + "): " + bound.detail;
            return bound.runtime
                ? { runtime: bound.runtime, module: loaded.module, detail: moduleDetail, factoryReturnedPromise: false }
                : { runtime: null, module: loaded.module, detail: moduleDetail, factoryReturnedPromise: false };
        }

        if (typeof loaded.factory === "function") {
            var resolved = await resolveEmscriptenRuntime({
                factory: loaded.factory,
                artifactUrl: loaded.artifactUrl,
                locateFile: settings.locateFile || createLocateFile(loaded.artifactUrl),
                factoryArguments: settings.factoryArguments,
                expectedAbiVersion: settings.expectedAbiVersion,
                codec: settings.codec
            });
            var factoryDetail = loaded.name + " (" + loaded.exportName + "): " + resolved.detail;
            return {
                runtime: resolved.runtime,
                module: resolved.module,
                detail: factoryDetail,
                factoryReturnedPromise: resolved.factoryReturnedPromise
            };
        }

        return {
            runtime: null,
            module: null,
            detail: "no wasmi runtime artifact could be loaded (tried " + urls.join(", ") + "): "
                + loaded.failures.join("; "),
            factoryReturnedPromise: false
        };
    }

    // ---- worker-side instance ownership -----------------------------------------------------

    /**
     * Worker-owned instance table.
     *
     * The wire carries a `u32` handle; native handles are `u64`. The worker allocates the `u32`
     * itself, monotonically, and never reuses one — a request for a destroyed handle therefore
     * answers InvalidHandle even if the native registry later recycles its own slot with a new
     * generation. The table is per worker, bounded by MAX_INSTANCES, and cleared by shutdown.
     *
     * Cancellation: the protocol has no cancel op, so a host-side `Cancel` cannot interrupt a call
     * the worker already accepted. The worker still answers it in arrival order; the host's request
     * table treats the completion as stale and drops it. A cancelled *create* therefore leaves a
     * live worker instance nobody holds — bounded by MAX_INSTANCES, released by Destroy (once the
     * managed enum grows a member for it) or by shutdown, which destroys every entry.
     */
    function createWorkerState() {
        return { instances: new Map(), nextInstanceId: 1 };
    }

    var sharedState = null;

    function ensureState(state) {
        if (state && state.instances) return state;
        if (!sharedState) sharedState = createWorkerState();
        return sharedState;
    }

    function takeInstanceId(state) {
        var id = state.nextInstanceId;
        if (id > 0xFFFFFFFF) return 0;
        state.nextInstanceId = id + 1;
        return id;
    }

    function findInstance(state, instanceHandle) {
        return state.instances.get(instanceHandle) || null;
    }

    /** Destroys every native instance this worker owns. Best effort, exactly once per entry. */
    function disposeInstances(state, runtime) {
        if (!state || !state.instances) return 0;
        var destroyed = 0;
        state.instances.forEach(function (entry) {
            if (runtime && typeof runtime.destroy === "function") {
                try {
                    runtime.destroy(entry.nativeHandle);
                } catch (error) {
                    // Best effort: a teardown must never throw back into the worker.
                }
            }
            destroyed++;
        });
        state.instances.clear();
        return destroyed;
    }

    // ---- request dispatch -------------------------------------------------------------------

    function failureStatusOf(error) {
        if (error && isKnownStatus(error.status) && error.status !== STATUS.Ok) return error.status;
        return STATUS.Panic;
    }

    // Non-output operations have no required capacity to report on the v3 wire.
    function nonOutputFailure(status, message) {
        return status === STATUS.BufferTooSmall
            ? { status: STATUS.Panic, message: "Protocol violation: BufferTooSmall on a non-output operation. " + message }
            : { status: status, message: message };
    }

    function respondCall(requestId, op, outcome, capacity) {
        if (!outcome || typeof outcome.status !== "number") {
            return encodeError(requestId, op, STATUS.Panic, "The wasmi runtime returned no status.");
        }
        if (outcome.status === STATUS.Ok) {
            if (isGuestCallOp(op) && (!view(outcome.output) || view(outcome.output).length > capacity)) {
                return encodeError(requestId, op, STATUS.Panic, "The wasmi runtime returned an invalid successful output length.");
            }
            return encodeOk(requestId, op, {
                fuel: outcome.fuel === undefined ? 0n : outcome.fuel,
                payload: outcome.output,
                logs: outcome.logs || [],
                droppedLogs: outcome.droppedLogs || 0
            });
        }
        if (!isKnownStatus(outcome.status)) {
            return encodeError(requestId, op, STATUS.Panic,
                "The wasmi runtime returned unknown status " + outcome.status + ".");
        }
        if (!isGuestCallOp(op) && outcome.status === STATUS.BufferTooSmall) {
            var violation = nonOutputFailure(outcome.status, outcome.message || "The wasmi runtime returned BufferTooSmall.");
            return encodeError(requestId, op, violation.status, violation.message);
        }
        if (isGuestCallOp(op) && outcome.status === STATUS.BufferTooSmall &&
            (!Number.isInteger(outcome.requiredCapacity) || outcome.requiredCapacity <= capacity || outcome.requiredCapacity > 0xFFFFFFFF)) {
            return encodeError(requestId, op, STATUS.Panic, "The wasmi runtime returned an invalid required capacity.");
        }
        return encodeError(requestId, op, outcome.status,
            outcome.message || defaultStatusMessage("the wasmi runtime", outcome.status),
            { fuel: outcome.fuel, logs: outcome.logs, droppedLogs: outcome.droppedLogs,
                requiredCapacity: isGuestCallOp(op) && outcome.status === STATUS.BufferTooSmall ? outcome.requiredCapacity : 0 });
    }

    function handleValidate(buffer, request, runtime) {
        var payload = readValidatePayload(buffer, request);
        if (!payload) {
            return encodeError(request.requestId, request.op, STATUS.InvalidArgument,
                "The validate payload does not match its declared lengths or budget.");
        }

        if (!runtime) {
            return encodeError(request.requestId, request.op, STATUS.HostUnavailable, NO_RUNTIME_MESSAGE);
        }

        var outcome;
        try {
            outcome = runtime.validate(payload.module, payload.budget);
        } catch (error) {
            var failure = nonOutputFailure(failureStatusOf(error), "The wasmi runtime threw: " + messageOf(error));
            return encodeError(request.requestId, request.op, failure.status, failure.message);
        }

        if (!outcome || typeof outcome.status !== "number") {
            return encodeError(request.requestId, request.op, STATUS.Panic,
                "The wasmi runtime returned no status.");
        }
        if (outcome.status === STATUS.Ok) return encodeOk(request.requestId, request.op);
        if (!isKnownStatus(outcome.status)) {
            return encodeError(request.requestId, request.op, STATUS.Panic,
                "The wasmi runtime returned unknown status " + outcome.status + ".");
        }
        var failure = nonOutputFailure(outcome.status, outcome.message || "Validation failed.");
        return encodeError(request.requestId, request.op, failure.status, failure.message);
    }

    function handleCreate(buffer, request, runtime, state) {
        var payload = readCreatePayload(buffer, request);
        if (!payload) {
            return encodeError(request.requestId, request.op, STATUS.InvalidArgument,
                "The create payload does not match its declared lengths or budget.");
        }
        if (!runtime) {
            return encodeError(request.requestId, request.op, STATUS.HostUnavailable, NO_RUNTIME_MESSAGE);
        }
        if (state.instances.size >= MAX_INSTANCES) {
            return encodeError(request.requestId, request.op, STATUS.Busy,
                "The worker already holds " + state.instances.size + " instances; destroy one before creating another.");
        }

        var outcome;
        try {
            outcome = runtime.create(payload.module, payload.budget, payload.catalog);
        } catch (error) {
            var failure = nonOutputFailure(failureStatusOf(error), "The wasmi runtime threw: " + messageOf(error));
            return encodeError(request.requestId, request.op, failure.status, failure.message);
        }

        if (!outcome || typeof outcome.status !== "number") {
            return encodeError(request.requestId, request.op, STATUS.Panic,
                "The wasmi runtime returned no status.");
        }
        if (outcome.status !== STATUS.Ok) {
            if (!isKnownStatus(outcome.status)) {
                return encodeError(request.requestId, request.op, STATUS.Panic,
                    "The wasmi runtime returned unknown status " + outcome.status + ".");
            }
            var failure = nonOutputFailure(outcome.status,
                outcome.message || defaultStatusMessage("sm_host_instance_create", outcome.status));
            return encodeError(request.requestId, request.op, failure.status, failure.message);
        }

        if (typeof outcome.instanceHandle !== "bigint" || outcome.instanceHandle === 0n) {
            return encodeError(request.requestId, request.op, STATUS.Panic,
                "The wasmi runtime answered Create without a native instance handle.");
        }

        var instanceHandle = takeInstanceId(state);
        if (instanceHandle === 0) {
            try {
                runtime.destroy(outcome.instanceHandle);
            } catch (error) {
                // Best effort; the id space is exhausted, so the instance cannot be addressed.
            }
            return encodeError(request.requestId, request.op, STATUS.Busy,
                "The worker exhausted its instance id space.");
        }

        state.instances.set(instanceHandle, { nativeHandle: outcome.instanceHandle });

        return encodeOk(request.requestId, request.op, {
            fuel: outcome.fuel,
            logs: outcome.logs || [],
            droppedLogs: outcome.droppedLogs || 0,
            instanceHandle: instanceHandle,
            snapshotVersion: outcome.snapshotVersion || 0,
            features: outcome.features || 0,
            hasWorldGenHook: outcome.hasWorldGenHook === true,
            hasBlockBreakHook: outcome.hasBlockBreakHook === true,
            // The create tail is a whitelist: a field the runtime reports but this object omits is silently
            // dropped, which is exactly how a `hasUse` that the native host answered could vanish.
            hasUseHook: outcome.hasUseHook === true,
            hasAiHook: outcome.hasAiHook === true
        });
    }

    /** Human name of a call op, for error text only. */
    function callOpName(op) {
        if (op === OP_WORLD_GEN_CALL) return "worldgen";
        if (op === OP_USE_CALL) return "item-use";
        if (op === OP_AI_CALL) return "AI";
        return "block-break";
    }

    function handleGuestCall(buffer, request, runtime, state, op, readPayload) {
        var payload = readPayload(buffer, request);
        if (!payload) {
            return encodeError(request.requestId, request.op, STATUS.InvalidArgument,
                "The " + callOpName(op) + " call payload does not match its declared lengths or context.");
        }
        if (!runtime) {
            return encodeError(request.requestId, request.op, STATUS.HostUnavailable, NO_RUNTIME_MESSAGE);
        }

        var entry = findInstance(state, payload.instanceHandle);
        if (!entry) {
            return encodeError(request.requestId, request.op, STATUS.InvalidHandle,
                "Instance handle " + payload.instanceHandle + " is not live in this worker.");
        }

        var outcome;
        try {
            if (op === OP_WORLD_GEN_CALL) {
                outcome = runtime.worldGen(entry.nativeHandle, payload.context, payload.snapshot, payload.commandsCapacity);
            } else if (op === OP_USE_CALL) {
                outcome = runtime.use(entry.nativeHandle, payload.context, payload.commandsCapacity);
            } else if (op === OP_AI_CALL) {
                outcome = runtime.ai(entry.nativeHandle, payload.input, payload.commandsCapacity);
            } else {
                outcome = runtime.blockBreak(entry.nativeHandle, payload.context, payload.dropsCapacity);
            }
        } catch (error) {
            if (failureStatusOf(error) === STATUS.InvalidHandle) state.instances.delete(payload.instanceHandle);
            // A thrown BufferTooSmall has no trustworthy native out_len to put on the wire.
            var failure = failureStatusOf(error);
            if (failure === STATUS.BufferTooSmall) failure = STATUS.Panic;
            return encodeError(request.requestId, request.op, failure,
                "The wasmi runtime threw: " + messageOf(error));
        }

        // A native InvalidHandle means the registry slot is gone (or generation-mismatched). The
        // worker id is retired immediately so a later request cannot reach the same slot.
        if (outcome && outcome.status === STATUS.InvalidHandle) {
            state.instances.delete(payload.instanceHandle);
        }

        return respondCall(request.requestId, request.op, outcome,
            op === OP_BLOCK_BREAK_CALL ? payload.dropsCapacity : payload.commandsCapacity);
    }

    function handleDestroy(buffer, request, runtime, state) {
        var payload = readInstanceHandlePayload(buffer, request);
        if (!payload) {
            return encodeError(request.requestId, request.op, STATUS.InvalidArgument,
                "The destroy payload must carry exactly one non-zero instance handle.");
        }
        if (!runtime) {
            return encodeError(request.requestId, request.op, STATUS.HostUnavailable, NO_RUNTIME_MESSAGE);
        }

        var entry = findInstance(state, payload.instanceHandle);
        if (!entry) {
            return encodeError(request.requestId, request.op, STATUS.InvalidHandle,
                "Instance handle " + payload.instanceHandle + " is not live in this worker.");
        }

        // Retire the id before the native call: even a failed destroy must not leave an addressable
        // entry behind, and the id is never reused.
        state.instances.delete(payload.instanceHandle);

        var outcome;
        try {
            outcome = runtime.destroy(entry.nativeHandle);
        } catch (error) {
            var failure = nonOutputFailure(failureStatusOf(error),
                "The wasmi runtime threw while destroying the instance: " + messageOf(error));
            return encodeError(request.requestId, request.op, failure.status, failure.message);
        }

        return respondCall(request.requestId, request.op, outcome);
    }

    function handleLogs(buffer, request, runtime, state) {
        var payload = readInstanceHandlePayload(buffer, request);
        if (!payload) {
            return encodeError(request.requestId, request.op, STATUS.InvalidArgument,
                "The logs payload must carry exactly one non-zero instance handle.");
        }
        if (!runtime) {
            return encodeError(request.requestId, request.op, STATUS.HostUnavailable, NO_RUNTIME_MESSAGE);
        }

        var entry = findInstance(state, payload.instanceHandle);
        if (!entry) {
            return encodeError(request.requestId, request.op, STATUS.InvalidHandle,
                "Instance handle " + payload.instanceHandle + " is not live in this worker.");
        }

        var outcome;
        try {
            outcome = runtime.logs(entry.nativeHandle);
        } catch (error) {
            if (failureStatusOf(error) === STATUS.InvalidHandle) state.instances.delete(payload.instanceHandle);
            var failure = nonOutputFailure(failureStatusOf(error),
                "The wasmi runtime threw while draining logs: " + messageOf(error));
            return encodeError(request.requestId, request.op, failure.status, failure.message);
        }

        return respondCall(request.requestId, request.op, outcome);
    }

    /**
     * Answers one request envelope. Returns the encoded response, or null when the request cannot
     * be decoded (there is no request id to correlate a reply with).
     *
     * Requests are served strictly one at a time, in arrival order: the worker is the only thread
     * that touches native state, and the managed transport is a positional FIFO. `state` is the
     * worker's instance table; direct callers may omit it (a shared table is used) but should pass
     * their own when they need create/call sequences to correlate.
     */
    function handleRequest(buffer, runtime, state) {
        var request = decodeRequest(buffer);
        if (!request) return null;

        var table = ensureState(state);

        switch (request.op) {
            case OP_VALIDATE:
                return handleValidate(buffer, request, runtime);
            case OP_CREATE:
                return handleCreate(buffer, request, runtime, table);
            case OP_WORLD_GEN_CALL:
                return handleGuestCall(buffer, request, runtime, table, OP_WORLD_GEN_CALL, readWorldGenCallPayload);
            case OP_BLOCK_BREAK_CALL:
                return handleGuestCall(buffer, request, runtime, table, OP_BLOCK_BREAK_CALL, readBlockBreakCallPayload);
            case OP_USE_CALL:
                return handleGuestCall(buffer, request, runtime, table, OP_USE_CALL, readUseCallPayload);
            case OP_AI_CALL:
                return handleGuestCall(buffer, request, runtime, table, OP_AI_CALL, readAiCallPayload);
            case OP_DESTROY:
                return handleDestroy(buffer, request, runtime, table);
            case OP_LOGS:
                return handleLogs(buffer, request, runtime, table);
            default:
                return null;
        }
    }

    // ---- buffered worker handshake ----------------------------------------------------------

    /**
     * Handshake controller: installs message handling before the runtime exists, buffers requests
     * until it resolves, and guarantees that `ready` never follows `unavailable` (or the reverse).
     *
     * Ordering is a hard contract, not a preference. The managed transport is a positional FIFO
     * (`SurvMineWasmWorkerBridge.jslib` pushes responses and pops the front), so responses are
     * emitted in arrival order, never reordered by request id.
     *
     * Shutdown is the disposal point: every native instance the worker owns is destroyed and the
     * table is cleared before `unavailable` is announced.
     */
    function createWorkerHandshake(scope, options) {
        if (!scope || typeof scope.postMessage !== "function") {
            throw new TypeError("createWorkerHandshake: a scope with postMessage is required.");
        }

        var settings = options || {};
        var timeoutMs = settings.timeoutMs === undefined ? DEFAULT_TIMEOUT_MS : settings.timeoutMs;
        if (typeof timeoutMs !== "number" || !isFinite(timeoutMs) || timeoutMs <= 0) {
            throw new RangeError("timeoutMs must be a positive finite number of milliseconds.");
        }
        var maxBufferedRequests = settings.maxBufferedRequests === undefined
            ? MAX_BUFFERED_REQUESTS
            : settings.maxBufferedRequests;
        var maxBufferedBytes = settings.maxBufferedBytes === undefined
            ? MAX_BUFFERED_BYTES
            : settings.maxBufferedBytes;

        var state = createWorkerState();
        var phase = "starting";
        var runtime = null;
        var detail = "The wasmi runtime is starting.";
        var buffered = [];
        var bufferedBytes = 0;
        var settled = false;
        var timer = null;
        var counts = { posted: 0, postFailures: 0, buffered: 0, served: 0, dropped: 0, overflow: 0 };
        var resolveStarted;
        var started = new Promise(function (resolve) {
            resolveStarted = resolve;
        });

        function safePost(payload) {
            try {
                scope.postMessage(payload);
                counts.posted++;
                return true;
            } catch (error) {
                counts.postFailures++;
                // No response can safely be substituted: the native operation may already have
                // run (especially Destroy). Stop dispatch immediately and surface an uncaught
                // worker error, including when this post was made from a promise callback.
                phase = "failed";
                detail = "The worker could not post a message: " + messageOf(error);
                settled = true;
                clearTimer();
                buffered = [];
                bufferedBytes = 0;
                resolveStarted({ state: phase, runtime: null, detail: detail });
                var failure = new Error(detail);
                setTimeout(function () { throw failure; }, 0);
                return false;
            }
        }

        function clearTimer() {
            if (timer !== null) {
                clearTimeout(timer);
                timer = null;
            }
        }

        function answerReady(bytes) {
            var response;
            try {
                response = handleRequest(bytes, runtime, state);
            } catch (error) {
                // A dispatch bug must never take the worker down silently: answer Panic if the
                // request can still be decoded, otherwise drop it.
                var request = decodeRequest(bytes);
                response = request
                    ? encodeError(request.requestId, request.op, STATUS.Panic,
                        "The worker failed while dispatching: " + messageOf(error))
                    : null;
            }
            if (!response) {
                counts.dropped++;
                return;
            }
            if (safePost({ type: "response", bytes: response })) counts.served++;
        }

        function answerUnavailable(bytes) {
            var request = decodeRequest(bytes);
            if (!request) {
                counts.dropped++;
                return;
            }
            var response = encodeError(request.requestId, request.op, STATUS.HostUnavailable,
                "The wasmi runtime is unavailable: " + detail);
            if (safePost({ type: "response", bytes: response })) counts.served++;
        }

        /** Serves everything that arrived while starting, in arrival order. */
        function flush() {
            var pending = buffered;
            buffered = [];
            bufferedBytes = 0;
            for (var i = 0; i < pending.length; i++) {
                if (phase === "ready") answerReady(pending[i]);
                else if (phase === "unavailable") answerUnavailable(pending[i]);
                else break;
            }
        }

        function settleReady(resolved) {
            if (settled) return false;
            settled = true;
            clearTimer();
            runtime = resolved.runtime;
            detail = resolved.detail || "The emscripten wasmi runtime is ready.";
            phase = "ready";
            if (!safePost({ type: "ready", detail: detail, wireVersion: VERSION, schema: "survmine-wasm-worker-ready-v1" })) return false;
            flush();
            resolveStarted({ state: phase, runtime: runtime, detail: detail });
            return true;
        }

        function settleUnavailable(reason) {
            if (settled) return false;
            settled = true;
            clearTimer();
            runtime = null;
            detail = reason || "The wasmi runtime is unavailable.";
            phase = "unavailable";
            if (!safePost({ type: "unavailable", detail: detail })) return false;
            flush();
            resolveStarted({ state: phase, runtime: null, detail: detail });
            return true;
        }

        /**
         * Starts resolution. `source` is a resolver function or a result object; either may be a
         * promise. A resolver that settles after the timeout (or after shutdown) is ignored, so
         * `ready` can never follow `unavailable`.
         */
        function start(source) {
            Promise.resolve()
                .then(function () {
                    return typeof source === "function" ? source() : source;
                })
                .then(function (resolved) {
                    if (settled) return;
                    if (!resolved) return settleUnavailable("The runtime resolver returned nothing.");
                    if (resolved.runtime) return settleReady(resolved);
                    return settleUnavailable(resolved.detail || "No usable wasmi runtime was resolved.");
                })
                .catch(function (error) {
                    if (settled) return;
                    settleUnavailable("The wasmi runtime could not be resolved: " + messageOf(error));
                });
            return started;
        }

        function handleMessage(event) {
            if (phase === "failed") return;
            var data = event && event.data;
            if (!data || data.type !== "request") return;

            var bytes = view(data.bytes);
            if (!bytes || bytes.length === 0) {
                counts.dropped++;
                return;
            }

            if (phase === "ready") {
                answerReady(bytes);
                return;
            }
            if (phase === "unavailable") {
                answerUnavailable(bytes);
                return;
            }

            // Still starting. Copy: the caller may recycle or detach its buffer.
            var copy = new Uint8Array(bytes.length);
            copy.set(bytes);
            buffered.push(copy);
            bufferedBytes += copy.length;
            counts.buffered++;

            if (buffered.length > maxBufferedRequests || bufferedBytes > maxBufferedBytes) {
                counts.overflow++;
                // Fail the whole handshake rather than lose a request or flush out of order.
                settleUnavailable("The worker buffered more than " + maxBufferedRequests + " requests / "
                    + maxBufferedBytes + " bytes before the runtime resolved.");
            }
        }

        function shutdown(reason) {
            var text = reason || "The worker was shut down.";
            disposeInstances(state, runtime);
            runtime = null;
            if (phase === "starting") {
                settleUnavailable(text);
                return;
            }
            if (phase === "ready") {
                phase = "unavailable";
                detail = text;
                safePost({ type: "unavailable", detail: detail });
            }
        }

        function stats() {
            return {
                state: phase,
                detail: detail,
                buffered: buffered.length,
                bufferedBytes: bufferedBytes,
                posted: counts.posted,
                postFailures: counts.postFailures,
                bufferedTotal: counts.buffered,
                served: counts.served,
                dropped: counts.dropped,
                overflow: counts.overflow,
                instances: state.instances.size
            };
        }

        timer = setTimeout(function () {
            settleUnavailable("The wasmi runtime did not resolve within " + timeoutMs + " ms.");
        }, timeoutMs);
        if (timer && typeof timer.unref === "function") timer.unref();

        return {
            start: start,
            handleMessage: handleMessage,
            shutdown: shutdown,
            stats: stats,
            getState: function () { return phase; },
            getRuntime: function () { return runtime; },
            getStateTable: function () { return state; },
            started: started
        };
    }

    /**
     * Worker-mode wiring: install `onmessage` synchronously, then resolve the runtime and announce
     * `ready` or `unavailable`. Returns the handshake controller (its `started` promise settles on
     * `ready` or `unavailable`).
     */
    function installWorker(scope, options) {
        if (!scope || typeof scope.postMessage !== "function") {
            throw new TypeError("installWorker: a worker scope with postMessage is required.");
        }

        var settings = options || {};
        var handshake = createWorkerHandshake(scope, settings);

        scope.onmessage = function (event) {
            handshake.handleMessage(event);
        };

        var source;
        if (settings.runtime) {
            source = function () {
                return { runtime: settings.runtime, detail: "A runtime was injected by the caller." };
            };
        } else if (typeof settings.resolver === "function") {
            source = settings.resolver;
        } else if (settings.factory !== undefined || settings.module) {
            source = function () {
                return resolveEmscriptenRuntime({
                    factory: settings.factory,
                    module: settings.module,
                    locateFile: settings.locateFile,
                    factoryArguments: settings.factoryArguments,
                    expectedAbiVersion: settings.expectedAbiVersion,
                    codec: settings.codec
                });
            };
        } else {
            source = function () {
                return resolveFromWorkerScope(scope, settings);
            };
        }

        handshake.start(source);
        return handshake;
    }

    return {
        REQUEST_MAGIC: REQUEST_MAGIC,
        RESPONSE_MAGIC: RESPONSE_MAGIC,
        VERSION: VERSION,
        ABI_VERSION: ABI_VERSION,
        HEADER_BYTES: HEADER_BYTES,
        RESPONSE_PAYLOAD_HEADER_BYTES: RESPONSE_PAYLOAD_HEADER_BYTES,
        BUDGET_BYTES: BUDGET_BYTES,
        MAX_MODULE_BYTES: MAX_MODULE_BYTES,
        MAX_DETAIL_BYTES: MAX_DETAIL_BYTES,
        MAX_ENVELOPE_BYTES: MAX_ENVELOPE_BYTES,
        MAX_CATALOG_BYTES: MAX_CATALOG_BYTES,
        MAX_SNAPSHOT_BYTES: MAX_SNAPSHOT_BYTES,
        MAX_PAYLOAD_BYTES: MAX_PAYLOAD_BYTES,
        USE_CONTEXT_BYTES: USE_CONTEXT_BYTES,
        MAX_USE_OUTPUT_BYTES: MAX_USE_OUTPUT_BYTES,
        MAX_USE_HELD_COUNT: MAX_USE_HELD_COUNT,
        MAX_USE_DROP_COUNT: MAX_USE_DROP_COUNT,
        MAX_LOG_ENTRIES_PER_RESPONSE: MAX_LOG_ENTRIES_PER_RESPONSE,
        MAX_LOG_MESSAGE_BYTES: MAX_LOG_MESSAGE_BYTES,
        MAX_LOG_BLOCK_BYTES: MAX_LOG_BLOCK_BYTES,
        CALL_BODY_HEADER_BYTES: CALL_BODY_HEADER_BYTES,
        CREATE_TAIL_BYTES: CREATE_TAIL_BYTES,
        WORLDGEN_CONTEXT_BYTES: WORLDGEN_CONTEXT_BYTES,
        BLOCK_BREAK_CONTEXT_BYTES: BLOCK_BREAK_CONTEXT_BYTES,
        KNOWN_WORLDGEN_FEATURES: KNOWN_WORLDGEN_FEATURES,
        MAX_HANDLE_ORDINAL: MAX_HANDLE_ORDINAL,
        MAX_WORLDGEN_CELLS: MAX_WORLDGEN_CELLS,
        MAX_INSTANCES: MAX_INSTANCES,
        OP_VALIDATE: OP_VALIDATE,
        OP_CREATE: OP_CREATE,
        OP_WORLD_GEN_CALL: OP_WORLD_GEN_CALL,
        OP_BLOCK_BREAK_CALL: OP_BLOCK_BREAK_CALL,
        OP_USE_CALL: OP_USE_CALL,
        OP_AI_CALL: OP_AI_CALL,
        OP_DESTROY: OP_DESTROY,
        OP_LOGS: OP_LOGS,
        DEFAULT_ARTIFACT_URLS: DEFAULT_ARTIFACT_URLS,
        FACTORY_GLOBAL_NAMES: FACTORY_GLOBAL_NAMES,
        DEFAULT_TIMEOUT_MS: DEFAULT_TIMEOUT_MS,
        STATUS: STATUS,
        isKnownOp: isKnownOp,
        isCallOp: isCallOp,
        isKnownStatus: isKnownStatus,
        maxRequestEnvelopeBytes: maxRequestEnvelopeBytes,
        maxResponseEnvelopeBytes: maxResponseEnvelopeBytes,
        encodeBudget: encodeBudget,
        decodeBudget: decodeBudget,
        isValidBudget: isValidBudget,
        encodeValidateRequest: encodeValidateRequest,
        decodeRequest: decodeRequest,
        readValidatePayload: readValidatePayload,
        readCreatePayload: readCreatePayload,
        readWorldGenCallPayload: readWorldGenCallPayload,
        readBlockBreakCallPayload: readBlockBreakCallPayload,
        readUseCallPayload: readUseCallPayload,
        readUseContext: readUseContext,
        writeUseContext: writeUseContext,
        readInstanceHandlePayload: readInstanceHandlePayload,
        readWorldGenContext: readWorldGenContext,
        readBlockBreakContext: readBlockBreakContext,
        encodeCallBody: encodeCallBody,
        decodeCallBody: decodeCallBody,
        encodeOk: encodeOk,
        encodeError: encodeError,
        decodeResponse: decodeResponse,
        heapView: heapView,
        bindRuntime: bindRuntime,
        createEmscriptenRuntime: createEmscriptenRuntime,
        resolveEmscriptenRuntime: resolveEmscriptenRuntime,
        readArtifactExport: readArtifactExport,
        loadArtifactFromScope: loadArtifactFromScope,
        resolveFromWorkerScope: resolveFromWorkerScope,
        createLocateFile: createLocateFile,
        createWorkerState: createWorkerState,
        createWorkerHandshake: createWorkerHandshake,
        handleRequest: handleRequest,
        installWorker: installWorker
    };
});
