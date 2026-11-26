(function installDragonKeyText(root) {
  'use strict';
  // 1.8.1 (2026-11-18, RIVER computer-use bench F1/F2). A key on a real keyboard types the character it makes, and the
  // browser runs its own default actions on that character: Blink makes a keypress only from a key event that carries
  // text, and implicit form submission (Enter in a text field) and the new-line command (Enter, Shift+Enter, Alt+Enter
  // in a textarea or a contenteditable box) run on that keypress. A CDP keyDown without text is a raw key down: the
  // page's keydown listeners see it, the browser's character actions never run. Until 1.8.1 {key:"Enter"}, pressKey
  // Enter and every {chord} went out that way. Keys whose default action runs on the key down itself (Tab, Backspace,
  // Delete, the arrows, Home, End, Escape) type no character and are unchanged.
  //
  // This module is the one table of which character a key types under which modifiers; trustedKey and trustedChord
  // read it. The hello names FEATURE, so a caller can tell from /status whether {key:"Enter"} submits a form.
  // Pure: no chrome.*, no DOM, no Node.
  const ALT = 1, CTRL = 2, META = 4, SHIFT = 8;
  const FEATURE = 'key-text';

  // Named keys that type a character: the character, and the modifiers it is still typed under. Cmd or Ctrl make any
  // key a shortcut. Option+Space types a no-break space on a Mac, so Space keeps its plain space under Shift only.
  // Keys are the canonical names background.js#_canonicalKey gives (Return is Enter, Space is " ").
  const NAMED = Object.freeze({
    Enter: Object.freeze({ text: '\r', keepsUnder: SHIFT | ALT }),
    ' ': Object.freeze({ text: ' ', keepsUnder: SHIFT }),
  });

  // The character one press of `key` types with the CDP modifier mask held (Alt 1, Ctrl 2, Meta 4, Shift 8), or
  // undefined when it types none. {shortcut:true} is a chord's main key: the chord grammar upper-cases a single letter,
  // and a letter or digit there is a shortcut, so only the named keys above type in a chord. Outside a chord a single
  // character types itself with no modifier, as since 1.6.11.
  function keyText(key, modifiers, opts) {
    const k = String(key == null ? '' : key), mask = Number(modifiers) || 0;
    if (Object.prototype.hasOwnProperty.call(NAMED, k)) return (mask & ~NAMED[k].keepsUnder) ? undefined : NAMED[k].text;
    if (opts && opts.shortcut) return undefined;
    return !mask && Array.from(k).length === 1 ? k : undefined;
  }

  const api = Object.freeze({ FEATURE, NAMED, keyText });
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.DragonKeyText = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
