'use strict';

// Phase 0 error taxonomy. Keep every machine-readable code here so HTTP, MCP,
// receipts and the capability manifest cannot silently disagree.
const DEFINITIONS = Object.freeze({
  BAD_REQUEST: [false, false, 'fix the request and try again'],
  NOT_FOUND: [false, false, 'refresh identifiers and try again'],
  NO_EXTENSION: [true, true, 'reload extension'],
  INTERNAL: [false, false, 'contact support / file a bug'],
  FORBIDDEN_ORIGIN: [false, false, 'call from a localhost client'],
  UNAUTHORIZED: [true, true, 'read the token file and send Authorization: Bearer'],
  PAIRING_PENDING: [true, false, 'answer the Dragon Browser dialog on this Mac, then try Connect again'],
  PAIRING_DENIED: [false, false, 'click Connect in the extension options again and choose Allow in the dialog'],
  RPC_TIMEOUT: [true, false, 'inspect the previous action before retrying'],
  REC_INITIAL_FRAME_MISSING: [true, false, 'inspect retained recording evidence and reconnect the extension before retrying'],
  REC_FRAME_CAPTURE_EMPTY: [true, true, 'reset the debugger and retry recording'],
  REC_FRAME_PUSH_FAILED: [true, false, 'inspect bridge connectivity before retrying recording'],
  REC_VIEWPORT_SETUP_FAILED: [true, true, 'reset the viewport and retry recording'],
  REC_FRAME_MISMATCH: [true, false, 'inspect recording delivery telemetry before retrying'],
  REC_MASK_ATTESTATION_FAILED: [true, false, 'inspect privacy mask failure reasons before retrying'],
  REC_CLEANUP_FAILED: [true, false, 'inspect cleanup telemetry and reset the debugger before retrying'],
  ASSEMBLE_TIMEOUT: [true, true, 'retry assembly or raise DRAGON_FFMPEG_TIMEOUT_MS'],
  ASSEMBLE_FAILED: [true, false, 'inspect ffmpeg diagnostics and retained recording frames'],
  RECORDING_STOP_FAILED: [true, false, 'inspect the recording sidecar (events.json) and start a new recording'],
  RECORDING_STOP_UNACKNOWLEDGED: [true, true, 'retry stopRecording with the same id; nothing was finalized and the frames are kept (reconnect or reload the extension if it stays unacknowledged)'],
  REC_RECORDER_NOT_FOUND: [true, false, 'the extension lost this recorder (worker restart) or another recording owns the tab; the persisted frames are kept but the recording cannot be verified, record again'],
  REC_NAVIGATION_STALLED: [true, false, 'a navigation never completed while recording; wait for the page to load (or reload it) and record again'],
  REC_SIDECAR_WRITE_FAILED: [true, false, 'the recording verdict was kept but events.json could not be written; free disk space or fix the recording directory and record again'],
  REC_NOT_ASSEMBLABLE: [false, false, 'inspect the finalized recording sidecar; capture a new recording after fixing the failed gate'],
  PATH_OUTSIDE_ROOT: [false, false, 'choose a path inside the configured root'],
  CONFIRMATION_REQUIRED: [false, false, 'supply an explicit confirmation attribution'],
  DOWNLOAD_CANCELED: [true, true, 'start a new download'],
  DOWNLOAD_TIMEOUT: [true, false, 'inspect downloads before retrying'],
  DOWNLOAD_IN_PROGRESS: [true, true, 'wait for the current download'],
  DOWNLOAD_NOT_FOUND: [false, false, 'start the download again'],
  DOWNLOAD_PATH_INVALID: [false, false, 'choose a path inside DRAGON_OUT_DIR'],
  DOWNLOAD_SETUP_FAILED: [true, true, 'reload extension and retry'],
  DRAG_UNSUPPORTED: [false, false, 'use Lane A or a supported pointer idiom'],
  HTML5_DND_NOT_STARTED: [true, true, 're-resolve the draggable source and retry'],
  DRAG_INVALID: [false, false, 'fix the drag endpoints'],
  DRAG_TARGET_NOT_FOUND: [true, true, 're-resolve the drag target'],
  DRAG_TARGET_NOT_VISIBLE: [true, true, 'scroll the drag target into view'],
  SCROLL_INVALID: [false, false, 'fix the scroll request'],
  SCROLL_CONTAINER_NOT_FOUND: [true, true, 're-resolve the scroll container'],
  SCROLL_CONTAINER_NOT_VISIBLE: [true, true, 'make the scroll container visible'],
  SCROLL_PROBE_FAILED: [true, true, 'refresh the page snapshot and retry'],
  CLEAR_FAILED: [true, true, 're-resolve the field and retry'],
  CLEAR_TARGET_NOT_FOUND: [true, true, 're-resolve the field'],
  CLEAR_TARGET_NOT_VISIBLE: [true, true, 'make the field visible'],
  TYPE_TARGET_NOT_FOUND: [true, true, 're-resolve the field'],
  TYPE_VERIFY_FAILED: [true, false, 'read finalValue: the field holds something other than the requested text; inspect its format or validation before retrying'],
  TYPE_VERIFY_AMBIGUOUS: [false, false, 'the text was typed; read finalValue: the field re-rendered the number with one separator before three digits, which is the requested number only if that separator groups thousands. Check the displayed value against the app\'s number format (or declare the page language) before relying on it'],
  CLICK_TARGET_NOT_FOUND: [true, true, 're-perceive the page and re-resolve the target; it may not be rendered yet'],
  CLICK_TARGET_NOT_VISIBLE: [true, true, 'wait for the target to render or open its container, then retry'],
  CLICK_TARGET_DISABLED: [true, false, 'satisfy the rule that enables the control (e.g. a required field) before clicking'],
  CLICK_TARGET_COVERED: [true, true, 'dismiss the covering element or target the reachable duplicate'],
  FILL_TARGET_NOT_FOUND: [true, true, 're-resolve the field: {fill:{selector,value}} or {fill:value, selector}'],
  // {select} and {waitFor} misses (2026-10-28 canary): typed, with what the page showed, not INTERNAL.
  SELECT_TRIGGER_FAILED: [true, true, 'a select shows its current value: pass that as triggerText, or a CSS triggerSelector; press Escape first if a list is open'],
  SELECT_OPTION_NOT_FOUND: [true, true, 'pick one of the options[] the open list shows, by its text'],
  // Native <select> (1.6.11): picked by focus + typeahead, never by a click that opens the OS menu.
  SELECT_OPTION_AMBIGUOUS: [true, true, 'several options match: pass the full label as optionText, or optionValue / optionIndex'],
  SELECT_OPTION_DISABLED: [false, false, 'the option is disabled: a person cannot pick it either; check the rule that enables it'],
  SELECT_TARGET_DISABLED: [true, false, 'the select is disabled: satisfy the rule that enables it before picking'],
  SELECT_NATIVE_MULTIPLE_UNSUPPORTED: [false, false, 'a <select multiple> renders its options in the page: click each with {clickSelector}, holding Mod to add'],
  SELECT_NATIVE_UNREACHABLE: [false, false, 'another option label begins the same way and typeahead lands on it first: pick this option by hand or report the labels'],
    CLICK_COUNT_INVALID: [false, false, 'clickCount is 1 (default), 2 (double-click) or 3 (triple-click)'],
  CLICK_BUTTON_INVALID: [false, false, 'button is left (default), right or middle'],
  KEY_UNKNOWN: [false, false, 'use a named key (Enter, Tab, Escape, Backspace, Delete, Insert, Home, End, PageUp, PageDown, arrows, F1-F12, Space) or one character; text goes through {type}'],
  FILL_UNSUPPORTED_NATIVE: [false, false, 'this native control has no trusted keyboard path (a colour picker, a step=any range): report it or use the documented alternative in the hint'],
  RANGE_TOO_FINE: [false, false, 'drag the range thumb close with {drag}, then fill the last steps'],
  // 1.6.11 raw trusted input — refused before any event is sent.
  RAW_INVALID: [false, false, 'fix the raw event named in index/hint; nothing was sent'],
  RAW_TOO_LONG: [false, false, 'split the raw list: at most 200 events and 10 s of waits per step'],
  CLICK_INPUT_INVALID: [false, false, 'input is "touch" or "mouse"'],
  TOUCH_NEEDS_MOBILE_VIEWPORT: [false, false, 'set {viewport:{w,h,mobile:true}} first; touch is off on a desktop page'],
  // 1.9 M1 device profiles, rotate and touch gestures.
  DEVICE_UNKNOWN: [false, false, 'pick an id from device.list; suggestions lists the closest names'],
  DEVICE_LANE_UNSUPPORTED: [false, false, 'this device has no such lane: use one of its lanes'],
  DEVICE_LANE_NOT_READY: [false, false, 'use lane emu until the android and ios lanes ship and device.doctor reports them ready'],
  DEVICE_ORIENTATION_INVALID: [false, false, 'orientation is portrait or landscape'],
  VIEWPORT_IDENTITY_INVALID: [false, false, 'fix the device profile identity: kind chrome-android, or safari-ios with its userAgent'],
  ROTATE_NEEDS_MOBILE_VIEWPORT: [false, false, 'set {device} or {viewport:{w,h,mobile:true}} before rotating'],
  ROTATE_INVALID: [false, false, 'rotate is portrait, landscape or toggle'],
  GESTURE_INVALID: [false, false, 'fix the gesture named in hint; nothing was sent'],
  // 1.9 M2 device.setup.
  SETUP_LANE_INVALID: [false, false, 'lane is android or ios'],
  SETUP_CONSENT_REQUIRED: [false, false, 'device.setup installs software: ask the person, then pass consent:true (consent:{license:true} for vendor terms)'],
  SETUP_BUSY: [true, true, 'a setup is already running: poll device.setupStatus'],
  SETUP_DISK_LOW: [false, false, 'free disk space (needBytes vs freeBytes), then run device.setup again'],
  FILE_CHOOSER_NOT_OPENED: [true, true, 'click the control that opens the file chooser, or use uploadFile with the file input selector'],
  FILE_CHOOSER_SINGLE: [false, false, 'this file input takes one file: pass a single path'],
  PERMISSIONS_INVALID: [false, false, 'use {permissions:{geolocation|camera|microphone|notifications:"grant"|"deny", position?}}, "status" or "reset"'],
  RAW_INPUT_FAILED: [true, false, 'the browser refused a raw event: check its fields (button, key, touch points); events before index were sent and anything held was released'],
  // FILL_FAILED was emitted since 1.6.x without a row (it answered 'contact support').
  FILL_FAILED: [true, true, 'perceive the field again and retry; if it still fails, click it and {type} the value'],
  WAIT_TIMEOUT: [true, true, 'the awaited text or selector did not appear: perceive the page, then wait for what is there (timeoutMs, 8000 max)'],
  WAIT_INVALID: [false, false, 'use {waitFor:"text or CSS selector"} or {waitFor:{text|selector, timeoutMs?}}'],
  FILL_INVALID: [false, false, 'use {fill:{selector,value}} or {fill:value, selector}'],
  STEP_UNKNOWN: [false, false, 'fix the step: see help for the do grammar'],
  DOM_HASH_UNAVAILABLE: [true, true, 'wait for the page to finish loading and retry'],
  FILL_MISMATCH: [true, true, 'inspect field constraints and retry'],
  FILE_NOT_FOUND: [false, false, 'choose an existing file'],
  INPUT_NOT_FOUND: [true, true, 're-resolve the file input'],
  // P4 upload door: a missing or malformed target is named as such, an artifact
  // miss keeps its own code, and only a well-formed path outside the allowlist is
  // FORBIDDEN (all three were "outside the allowlist" with no advice before).
  UPLOAD_TARGET_INVALID: [false, false, 'send exactly one target: path (string or string[]; files is an alias) or artifact (guid or guid[]), each a non-empty string'],
  UPLOAD_PATH_FORBIDDEN: [false, false, 'upload a file inside DRAGON_OUT_DIR or a DRAGON_UPLOAD_ROOTS root (copy it there first), or pass a download artifact handle'],
  ARTIFACT_NOT_FOUND: [false, false, 'use the artifact guid a download returned (downloadTo / waitDownload), or download the file again'],
  ARTIFACT_STALE: [false, false, 'the handle expired (24 h) or its file changed: download the file again'],
  SKILL_SAVE_CONFLICT: [true, true, 'reload the skill and retry the save'],
  DRAGON_OCCLUDED: [true, true, 'make the Dragon session window visible'],
  LANE_B_TAB_NOT_IN_SESSION: [false, false, 'that Lane B tab belongs to another session: use your own tabs (listTabs with lane:"B") or openTab a new one'],
  LANE_B_TAB_NOT_FOUND: [false, false, 'the Lane B tab is gone (closed or cleaned up after idling): listTabs with lane:"B", or openTab again'],
  SESSION_MISMATCH: [false, false, 'use the nonce returned by session.create (session.list never returns nonces), or create a new sessionId'],
  SYNTHETIC_FORBIDDEN: [false, false, 'use a trusted input primitive'],
  CIRCUIT_OPEN: [false, false, 'acknowledge circuit'],
  HANDOFF_REQUIRED: [true, false, 'complete the challenge manually, then resume with the validated checkpoint'],
  HANDOFF_CHECKPOINT_INVALID: [false, false, 'use the original tab, steps, and unmodified handoff checkpoint'],
  HANDOFF_NESTED_RESUME_UNSUPPORTED: [false, false, 'complete the challenge manually, then rerun the nested sequence from a reviewed state'],
  HANDOFF_EVIDENCE_FAILED: [true, false, 'no action was dispatched; retry the do call once the tab is responsive'],
  DESTRUCTIVE_HANDOFF_REQUIRED: [true, false, 'complete the dangerous step manually, then resume with its validated single-use checkpoint'],
  DESTRUCTIVE_HANDOFF_NESTED_UNSUPPORTED: [false, false, 'complete the nested action manually, then rerun from a reviewed state'],
  DESTRUCTIVE_HANDOFF_RESUME_INVALID: [false, false, 'use the original tab, skill, substituted steps, and unused danger checkpoint'],
  // C3.1: the one already-refused resume that gets its own name, so a human who
  // stepped away past the 15-minute TTL is told to re-run rather than left
  // guessing at a generic invalid. Still a refusal, still before any input.
  HANDOFF_EXPIRED: [false, false, 're-run the skill, flow or do to obtain a fresh handoff; the expired checkpoint cannot be spent'],
  RECEIPT_EMIT_FAILED: [true, true, 'inspect audit evidence before retrying the action'],
  CONTEXT_NO_MENU: [false, true, 'use an app-rendered context menu target or another RPC'],
  MENU_ITEM_NOT_FOUND: [true, true, 'inspect the returned visible items and correct item or path'],
  CHORD_BLACKLISTED: [false, true, 'use the dedicated closeTab or navigation RPC instead'],
  CONTEXT_MENU_IN_FRAME: [false, false, 'target a same-origin frame or operate inside the frame directly'],
  // B2 visualDiff typed failures — an unknown/evicted screenshot ref never
  // silently captures a substitute, and decode/dimension faults stay honest.
  EVIDENCE_REF_NOT_FOUND: [false, false, 're-capture the screenshot and use a fresh evidence ref'],
  IMAGE_DECODE_FAILED: [false, false, 're-capture the screenshot; the image bytes did not decode'],
  IMAGE_DIMENSION_MISMATCH: [false, false, 'equalize the viewport and re-capture both screenshots at the same size'],
  // R1a forced environment states, sensors, frame window and paint snapshot.
  ENV_INVALID: [false, false, 'fix the condition: see help for env.set (network, cpu, timezone, locale, media, animation, requests)'],
  ENV_UNSUPPORTED: [false, false, 'this browser lacks the CDP command the condition needs; drop that condition or use a newer Chrome'],
  ENV_APPLY_FAILED: [true, true, 'nothing was left half-applied (the change was rolled back); reset the debugger and retry env.set'],
  ENV_READBACK_MISMATCH: [true, true, 'the page did not read the requested condition, so it was rolled back; read mismatches[], then retry env.set'],
  ENV_READBACK_FAILED: [true, true, 'the isolated-world readback could not run; wait for the page to load and retry'],
  ENV_RESET_UNVERIFIED: [true, true, 'defaults were not confirmed by readback: call env.reset again before the next case (closeTab also restores them)'],
  ENV_EVIDENCE_TAB_REQUIRED: [false, false, 'animation playback rate is for evidence tabs only: pass role:"evidence" with it, and take verdicts from another tab'],
  SENSORS_START_FAILED: [true, true, 'nothing was left installed; reset the debugger and retry sensors.start'],
  SENSORS_NOT_RUNNING: [false, true, 'call sensors.start on this tab first'],
  FRAMES_BUSY: [true, false, 'stop the open frame window (frames.stop) or the recording on this tab first'],
  FRAMES_START_FAILED: [true, true, 'nothing was left running; retry frames.start'],
  FRAMES_NOT_RUNNING: [false, true, 'call frames.start on this tab first'],
  REC_BUSY_FRAMES: [true, false, 'a frame window is open on this tab: frames.stop it before startRecording'],
  PAINT_TARGET_NOT_FOUND: [true, true, 'no element matches the selector (or nth is past the matches): perceive the page and fix the selector'],
  PAINT_SNAPSHOT_FAILED: [true, true, 'DOMSnapshot returned no document; wait for the page to load and retry'],
  HELPER_INVALID: [false, false, 'fix the helper: a name that matches the pattern, a function expression body of at most 64 KiB, JSON args'],
  HELPER_UNKNOWN: [false, true, 'helpers.define the helper (a restarted bridge forgets them), then send the step again'],
  HELPER_NESTED: [false, false, 'put the {call} steps at the top level of the do (not inside if/repeat)'],
  TRIAL_INVALID: [false, false, 'frames.trial needs its action steps'],
  TRIAL_SETUP_FAILED: [true, false, 'the setup steps did not complete and no window was opened: put the page back and retry the trial'],
  FOREACH_INVALID: [false, false, 'fix the loop: {forEach:{name,values|range},steps:[plain steps]} at the top level of the do, at most 200 values and 800 expanded steps'],
  HELPER_PACK_FORBIDDEN: [false, false, 'name an absolute path under a helper pack root (DRAGON_HELPER_PACK_ROOTS, or the usual skill install folders)'],
  HELPER_PACK_HASH: [false, false, 'the pack file changed: send the sha256 of the pack as installed'],
  HELPER_PACK_INVALID: [false, false, 'name a regular .json file {schema:"dragon/helper-pack/v1",helpers:{name:body}} and its sha256'],
});

// Phase 1 hard-deny policy data. The MV3 worker consumes the equivalent
// normalized forms because CommonJS modules cannot be loaded outside the
// extension package; this export remains the canonical bridge/help source.
const CHORD_BLACKLIST = Object.freeze([
  'Mod+Q', 'Mod+W', 'Mod+N', 'Mod+T', 'Mod+Shift+Q', 'Mod+Shift+W',
  'Ctrl+Q', 'Ctrl+W', 'Ctrl+N', 'Ctrl+T', 'Ctrl+Shift+Q', 'Ctrl+Shift+W',
]);

// B1b canonical terminal vocabulary. extension/scan-core.js carries a
// byte-identical MV3 mirror; static acceptance requires exact parity. Bridge
// normalization falls back to `error` for any value outside this set.
const TERMINAL_REASONS = Object.freeze([
  'complete', 'budget-time', 'budget-bytes', 'budget-tokens',
  'cap-pages', 'cap-depth', 'cancelled', 'error',
]);

const CODES = Object.freeze(Object.keys(DEFINITIONS));

function describe(code, extra) {
  const row = DEFINITIONS[String(code || '').toUpperCase()] || [false, false, 'contact support / file a bug'];
  return {
    retryable: row[0],
    safeToRetry: row[1],
    suggestedAction: row[2],
    evidenceRef: extra && typeof extra.evidenceRef === 'string' ? extra.evidenceRef : null,
  };
}

module.exports = { describe, CODES, CHORD_BLACKLIST, TERMINAL_REASONS };
