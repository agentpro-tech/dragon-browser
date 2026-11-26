package app.dragon.ime;

// Dragon IME (1.10): commits text sent by broadcast into the focused field.
//   adb shell am broadcast -p app.dragon.ime -a app.dragon.ime.COMMIT --es b64 <base64 UTF-8>
//   adb shell am broadcast -p app.dragon.ime -a app.dragon.ime.CLEAR
// Base64 keeps every character (Vietnamese, emoji, quotes) intact through the adb shell.
// The result is written back as the broadcast's result data ("ok:<n chars>" or "no-field").

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.inputmethodservice.InputMethodService;
import android.os.Build;
import android.util.Base64;
import android.view.View;
import android.view.inputmethod.ExtractedText;
import android.view.inputmethod.ExtractedTextRequest;
import android.view.inputmethod.InputConnection;

import java.nio.charset.StandardCharsets;

public class DragonIme extends InputMethodService {
  static final String COMMIT = "app.dragon.ime.COMMIT";
  static final String CLEAR = "app.dragon.ime.CLEAR";
  static final String SENDER_PERMISSION = "android.permission.INJECT_EVENTS";
  private BroadcastReceiver receiver;

  @Override public void onCreate() {
    super.onCreate();
    receiver = new BroadcastReceiver() {
      @Override public void onReceive(Context c, Intent intent) {
        InputConnection ic = getCurrentInputConnection();
        if (ic == null) { setResultData("no-field"); return; }
        if (CLEAR.equals(intent.getAction())) {
          ExtractedText et = ic.getExtractedText(new ExtractedTextRequest(), 0);
          int len = et != null && et.text != null ? et.text.length() : 0;
          ic.beginBatchEdit();
          ic.setSelection(0, len);
          ic.commitText("", 1);
          ic.endBatchEdit();
          setResultData("ok:cleared");
          return;
        }
        String b64 = intent.getStringExtra("b64");
        if (b64 == null) { setResultData("no-text"); return; }
        String text;
        try { text = new String(Base64.decode(b64, Base64.DEFAULT), StandardCharsets.UTF_8); }
        catch (IllegalArgumentException e) { setResultData("bad-text"); return; }
        ic.commitText(text, 1);
        setResultData("ok:" + text.length());
      }
    };
    IntentFilter f = new IntentFilter();
    f.addAction(COMMIT);
    f.addAction(CLEAR);
    // Only a sender holding INJECT_EVENTS may type: the adb shell holds it, an app under test in the
    // same emulator cannot (signature permission), so it cannot type into whatever field has focus.
    if (Build.VERSION.SDK_INT >= 33) registerReceiver(receiver, f, SENDER_PERMISSION, null, Context.RECEIVER_EXPORTED);
    else registerReceiver(receiver, f, SENDER_PERMISSION, null);
  }

  @Override public void onDestroy() {
    try { unregisterReceiver(receiver); } catch (Exception ignored) {}
    super.onDestroy();
  }

  // No keys: the field keeps the whole screen, as with a hardware keyboard.
  @Override public View onCreateInputView() { return null; }
  @Override public boolean onEvaluateFullscreenMode() { return false; }
}
