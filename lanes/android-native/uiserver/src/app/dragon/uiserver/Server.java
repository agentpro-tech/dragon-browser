package app.dragon.uiserver;

// Dragon UI server (1.10, BA-1.10 FR-N2.1). `uiautomator dump` takes ~2 s a call and fails on a
// screen that never goes idle (N0 bench, 19/11: 1.9 s median; "could not get idle state" on an
// animated screen). This instrumentation keeps one UiAutomation connection open and answers on the
// abstract socket "dragon_ui" (reached with `adb forward tcp:N localabstract:dragon_ui`), one JSON
// request per line, one JSON answer per line:
//   {"cmd":"ping"}
//   {"cmd":"dump"}                         every window's nodes, without waiting for idle
//   {"cmd":"tap","x":540,"y":900,"holdMs":60}
//   {"cmd":"swipe","x1":..,"y1":..,"x2":..,"y2":..,"ms":250,"holdEndMs":0}
//   {"cmd":"pinch","cx":..,"cy":..,"from":200,"to":600,"ms":400}
//   {"cmd":"key","code":4}                 KEYCODE_BACK 4, HOME 3, APP_SWITCH 187
//   {"cmd":"seq"}                          how many screen changes so far (1.11, event-based masking)
//   {"cmd":"a11yscroll","dir":"forward","x":..,"y":..}  ACTION_SCROLL_* on the scrollable under x,y (1.11)
// Coordinates are screen pixels.
// 1.11: a connection's first line must be {"cmd":"hello","token":"..."} with the token Dragon passed
// to `am instrument -e token`; any other first line closes the connection (Astra 19/11: the adb
// forward port is open to every process of the Mac user, not only to Dragon).

import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.Instrumentation;
import android.app.UiAutomation;
import android.graphics.Rect;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.os.Bundle;
import android.os.SystemClock;
import android.view.InputDevice;
import android.view.KeyCharacterMap;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.accessibility.AccessibilityNodeInfo;
import android.view.accessibility.AccessibilityWindowInfo;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

public class Server extends Instrumentation {
  private UiAutomation ua;
  private final Object inputLock = new Object();
  private volatile byte[] token;
  // Screen changes seen through accessibility events since start (1.11): a recording reads the tree
  // again when this moves, instead of every 300 ms.
  private final java.util.concurrent.atomic.AtomicLong seq = new java.util.concurrent.atomic.AtomicLong();
  private volatile long lastEvent;
  // Counted only while a recording asks (cmd "watch"): no listener, no cost, the rest of the time.
  private UiAutomation.OnAccessibilityEventListener watcher;
  private volatile boolean watching;

  @Override public void onCreate(Bundle args) {
    super.onCreate(args);
    String t = args != null ? args.getString("token") : null;
    token = t != null && t.length() >= 16 ? t.getBytes(StandardCharsets.UTF_8) : null;
    start();
  }

  @Override public void onStart() {
    try {
      ua = getUiAutomation(UiAutomation.FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES);
      AccessibilityServiceInfo info = ua.getServiceInfo();
      info.flags |= AccessibilityServiceInfo.FLAG_INCLUDE_NOT_IMPORTANT_VIEWS
          | AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS
          | AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS;
      ua.setServiceInfo(info);
      watcher = e -> {
        switch (e.getEventType()) {
          case android.view.accessibility.AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED:
          case android.view.accessibility.AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED:
          case android.view.accessibility.AccessibilityEvent.TYPE_WINDOWS_CHANGED:
          case android.view.accessibility.AccessibilityEvent.TYPE_VIEW_SCROLLED:
          case android.view.accessibility.AccessibilityEvent.TYPE_VIEW_TEXT_CHANGED:
          case android.view.accessibility.AccessibilityEvent.TYPE_VIEW_FOCUSED:
          case android.view.accessibility.AccessibilityEvent.TYPE_NOTIFICATION_STATE_CHANGED:
            seq.incrementAndGet(); lastEvent = SystemClock.uptimeMillis(); break;
          default: break;
        }
      };
      LocalServerSocket server = new LocalServerSocket("dragon_ui");
      Bundle ready = new Bundle(); ready.putString("dragon", "ready");
      sendStatus(1, ready);
      while (true) {
        final LocalSocket sock = server.accept();
        new Thread(() -> serve(sock)).start();
      }
    } catch (Throwable t) {
      Bundle b = new Bundle(); b.putString("error", String.valueOf(t));
      finish(1, b);
    }
  }

  // Only the adb shell (uid 2000, what `adb forward` connects as) or root may drive the device; an
  // app under test in the same emulator could otherwise read every screen and tap anywhere.
  private static final int MAX_CLIENTS = 4;
  private final java.util.concurrent.atomic.AtomicInteger clients = new java.util.concurrent.atomic.AtomicInteger();

  private void serve(LocalSocket sock) {
    try {
      int uid = sock.getPeerCredentials().getUid();
      if ((uid != 2000 && uid != 0) || clients.incrementAndGet() > MAX_CLIENTS) {
        if (uid == 2000 || uid == 0) clients.decrementAndGet();
        sock.close(); return;
      }
    } catch (Throwable t) { try { sock.close(); } catch (Throwable ignored) {} return; }
    try (LocalSocket s = sock) {
      BufferedReader in = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8));
      OutputStream out = s.getOutputStream();
      // The hello must come whole within 2 s and 512 bytes: idle or dribbling connections cannot hold
      // the client slots (Fable, Neon 19/11).
      String line = readHello(s, in);
      if (line == null || !hello(line)) {
        out.write("{\"ok\":false,\"error\":\"auth\"}\n".getBytes(StandardCharsets.UTF_8)); out.flush();
        return;
      }
      s.setSoTimeout(0);
      out.write("{\"ok\":true,\"hello\":true}\n".getBytes(StandardCharsets.UTF_8)); out.flush();
      while ((line = in.readLine()) != null) {
        JSONObject res;
        long t0 = SystemClock.uptimeMillis();
        try { res = handle(new JSONObject(line)); }
        catch (Throwable t) { res = new JSONObject(); res.put("ok", false); res.put("error", String.valueOf(t)); }
        res.put("ms", SystemClock.uptimeMillis() - t0);
        out.write((res.toString() + "\n").getBytes(StandardCharsets.UTF_8));
        out.flush();
      }
    } catch (Throwable ignored) {}
    finally { clients.decrementAndGet(); }
  }

  private static String readHello(LocalSocket s, BufferedReader in) {
    long deadline = SystemClock.uptimeMillis() + 2000;
    StringBuilder b = new StringBuilder();
    try {
      while (b.length() <= 512) {
        long left = deadline - SystemClock.uptimeMillis();
        if (left <= 0) return null;
        s.setSoTimeout((int) left);
        int c = in.read();
        if (c < 0) return null;
        if (c == '\n') return b.toString();
        b.append((char) c);
      }
    } catch (Throwable t) { return null; }
    return null;
  }

  // No token from Dragon (started by hand) → nobody gets in.
  private boolean hello(String line) {
    try {
      JSONObject h = new JSONObject(line);
      byte[] want = token;
      if (want == null || !"hello".equals(h.optString("cmd"))) return false;
      return java.security.MessageDigest.isEqual(want, h.optString("token", "").getBytes(StandardCharsets.UTF_8));
    } catch (Throwable t) { return false; }
  }

  private JSONObject handle(JSONObject req) throws Exception {
    String cmd = req.optString("cmd");
    JSONObject res = new JSONObject();
    res.put("ok", true);
    switch (cmd) {
      case "ping": res.put("pong", true); break;
      case "dump": dump(res); break;
      case "tap": tap((float) req.getDouble("x"), (float) req.getDouble("y"), req.optLong("holdMs", 60)); break;
      case "swipe": swipe((float) req.getDouble("x1"), (float) req.getDouble("y1"), (float) req.getDouble("x2"), (float) req.getDouble("y2"), req.optLong("ms", 250), req.optLong("holdEndMs", 0)); break;
      case "pinch": pinch((float) req.getDouble("cx"), (float) req.getDouble("cy"), (float) req.getDouble("from"), (float) req.getDouble("to"), req.optLong("ms", 400)); break;
      case "key": key(req.getInt("code")); break;
      case "settext": setText(req.optString("text", ""), req.optBoolean("append", false), res); break;
      case "watch": { boolean on = req.optBoolean("on", true); if (on != watching) { ua.setOnAccessibilityEventListener(on ? watcher : null); watching = on; } res.put("watching", watching); break; }
      case "seq": res.put("seq", seq.get()); res.put("watching", watching); res.put("now", SystemClock.uptimeMillis()); res.put("last", lastEvent); break;
      case "a11yscroll": a11yScroll(req.optString("dir", "forward"), (float) req.optDouble("x", -1), (float) req.optDouble("y", -1), res); break;
      default: res.put("ok", false); res.put("error", "unknown cmd " + cmd);
    }
    return res;
  }

  // ── reading ────────────────────────────────────────────────────────────────
  private void dump(JSONObject res) throws Exception {
    res.put("seq", seq.get());
    JSONArray windows = new JSONArray();
    List<AccessibilityWindowInfo> list = ua.getWindows();
    AccessibilityNodeInfo active = ua.getRootInActiveWindow();
    // The display's real size: windows can be smaller (a dialog alone on screen) (Neon 19/11).
    try {
      android.graphics.Point pt = new android.graphics.Point();
      ((android.view.WindowManager) getContext().getSystemService(android.content.Context.WINDOW_SERVICE)).getDefaultDisplay().getRealSize(pt);
      JSONObject sc = new JSONObject(); sc.put("w", pt.x); sc.put("h", pt.y); res.put("screen", sc);
    } catch (Throwable ignored) {}
    res.put("foreground", active != null && active.getPackageName() != null ? active.getPackageName().toString() : JSONObject.NULL);
    for (AccessibilityWindowInfo w : list) {
      AccessibilityNodeInfo root = w.getRoot();
      if (root == null) continue;
      JSONObject jw = new JSONObject();
      jw.put("type", w.getType());
      jw.put("layer", w.getLayer());
      jw.put("active", w.isActive());
      jw.put("focused", w.isFocused());
      jw.put("pkg", root.getPackageName() != null ? root.getPackageName().toString() : "");
      Rect r = new Rect(); w.getBoundsInScreen(r);
      jw.put("b", new JSONArray(new int[] { r.left, r.top, r.right, r.bottom }));
      JSONArray nodes = new JSONArray();
      walk(root, -1, 0, nodes);
      jw.put("nodes", nodes);
      windows.put(jw);
    }
    // While windows change (a dialog opening or closing) getWindows() can come back empty or with
    // no roots for a moment (measured 19/11: an empty screen right after a permission dialog). The
    // active window's root is still there: answer with it rather than with nothing.
    if (windows.length() == 0 && active != null) {
      JSONObject jw = new JSONObject();
      jw.put("type", 1); jw.put("layer", 0); jw.put("active", true); jw.put("focused", true); jw.put("fallback", true);
      jw.put("pkg", active.getPackageName() != null ? active.getPackageName().toString() : "");
      Rect r = new Rect(); active.getBoundsInScreen(r);
      jw.put("b", new JSONArray(new int[] { r.left, r.top, r.right, r.bottom }));
      JSONArray nodes = new JSONArray();
      walk(active, -1, 0, nodes);
      jw.put("nodes", nodes);
      windows.put(jw);
    }
    res.put("windows", windows);
  }

  private void walk(AccessibilityNodeInfo n, int parent, int depth, JSONArray out) throws Exception {
    if (n == null || depth > 80 || out.length() > 4000) return;
    int me = out.length();
    JSONObject j = new JSONObject();
    j.put("p", parent);
    j.put("d", depth);
    put(j, "cls", n.getClassName());
    put(j, "pkg", n.getPackageName());
    if (!n.isPassword()) put(j, "text", n.getText()); // a password field's text never leaves the device
    put(j, "desc", n.getContentDescription());
    if (android.os.Build.VERSION.SDK_INT >= 26) put(j, "hint", n.getHintText());
    put(j, "id", n.getViewIdResourceName());
    Rect r = new Rect(); n.getBoundsInScreen(r);
    j.put("b", new JSONArray(new int[] { r.left, r.top, r.right, r.bottom }));
    flag(j, "cl", n.isClickable());
    flag(j, "lc", n.isLongClickable());
    flag(j, "fc", n.isFocusable());
    flag(j, "fd", n.isFocused());
    j.put("en", n.isEnabled());
    flag(j, "ck", n.isCheckable());
    flag(j, "cd", n.isChecked());
    flag(j, "sel", n.isSelected());
    flag(j, "pw", n.isPassword());
    flag(j, "sc", n.isScrollable());
    flag(j, "ed", n.isEditable());
    j.put("vis", n.isVisibleToUser());
    out.put(j);
    for (int i = 0; i < n.getChildCount(); i++) {
      AccessibilityNodeInfo c = n.getChild(i);
      if (c != null) walk(c, me, depth + 1, out);
    }
  }

  private static void put(JSONObject j, String k, CharSequence v) throws Exception { if (v != null && v.length() > 0) j.put(k, v.toString()); }
  private static void flag(JSONObject j, String k, boolean v) throws Exception { if (v) j.put(k, true); }

  // ── touching ───────────────────────────────────────────────────────────────
  private MotionEvent ev(long down, long t, int action, float x, float y) {
    MotionEvent e = MotionEvent.obtain(down, t, action, x, y, 0);
    e.setSource(InputDevice.SOURCE_TOUCHSCREEN);
    return e;
  }

  private void inject(MotionEvent e) { ua.injectInputEvent(e, true); e.recycle(); }

  private void tap(float x, float y, long holdMs) {
    synchronized (inputLock) {
      long down = SystemClock.uptimeMillis();
      inject(ev(down, down, MotionEvent.ACTION_DOWN, x, y));
      if (holdMs > 0) SystemClock.sleep(holdMs);
      inject(ev(down, SystemClock.uptimeMillis(), MotionEvent.ACTION_UP, x, y));
    }
  }

  private void swipe(float x1, float y1, float x2, float y2, long ms, long holdEndMs) {
    synchronized (inputLock) {
      long down = SystemClock.uptimeMillis();
      inject(ev(down, down, MotionEvent.ACTION_DOWN, x1, y1));
      int steps = (int) Math.max(4, ms / 8);
      for (int i = 1; i <= steps; i++) {
        float f = (float) i / steps;
        SystemClock.sleep(Math.max(1, ms / steps));
        inject(ev(down, SystemClock.uptimeMillis(), MotionEvent.ACTION_MOVE, x1 + (x2 - x1) * f, y1 + (y2 - y1) * f));
      }
      if (holdEndMs > 0) SystemClock.sleep(holdEndMs);
      inject(ev(down, SystemClock.uptimeMillis(), MotionEvent.ACTION_UP, x2, y2));
    }
  }

  // Two fingers on a horizontal line through (cx, cy), apart by `from` px at the start and `to` at the end.
  private void pinch(float cx, float cy, float from, float to, long ms) {
    synchronized (inputLock) {
      long down = SystemClock.uptimeMillis();
      MotionEvent.PointerProperties[] pp = new MotionEvent.PointerProperties[2];
      MotionEvent.PointerCoords[] pc = new MotionEvent.PointerCoords[2];
      for (int i = 0; i < 2; i++) { pp[i] = new MotionEvent.PointerProperties(); pp[i].id = i; pp[i].toolType = MotionEvent.TOOL_TYPE_FINGER; pc[i] = new MotionEvent.PointerCoords(); pc[i].pressure = 1; pc[i].size = 1; pc[i].y = cy; }
      pc[0].x = cx - from / 2; pc[1].x = cx + from / 2;
      inject(multi(down, down, MotionEvent.ACTION_DOWN, 1, pp, pc));
      inject(multi(down, SystemClock.uptimeMillis(), MotionEvent.ACTION_POINTER_DOWN | (1 << MotionEvent.ACTION_POINTER_INDEX_SHIFT), 2, pp, pc));
      int steps = (int) Math.max(4, ms / 8);
      for (int i = 1; i <= steps; i++) {
        float d = from + (to - from) * i / steps;
        pc[0].x = cx - d / 2; pc[1].x = cx + d / 2;
        SystemClock.sleep(Math.max(1, ms / steps));
        inject(multi(down, SystemClock.uptimeMillis(), MotionEvent.ACTION_MOVE, 2, pp, pc));
      }
      inject(multi(down, SystemClock.uptimeMillis(), MotionEvent.ACTION_POINTER_UP | (1 << MotionEvent.ACTION_POINTER_INDEX_SHIFT), 2, pp, pc));
      inject(multi(down, SystemClock.uptimeMillis(), MotionEvent.ACTION_UP, 1, pp, pc));
    }
  }

  private MotionEvent multi(long down, long t, int action, int count, MotionEvent.PointerProperties[] pp, MotionEvent.PointerCoords[] pc) {
    MotionEvent e = MotionEvent.obtain(down, t, action, count, pp, pc, 0, 0, 1, 1, 0, 0, InputDevice.SOURCE_TOUCHSCREEN, 0);
    return e;
  }

  // Fallback typing (Dragon IME unavailable for a moment): the focused editable field's text is set
  // through accessibility (ACTION_SET_TEXT), as an accessibility service would; append adds to it.
  private void setText(String text, boolean append, JSONObject res) throws Exception {
    AccessibilityNodeInfo f = ua.findFocus(AccessibilityNodeInfo.FOCUS_INPUT);
    if (f == null || !f.isEditable()) { res.put("ok", false); res.put("error", "no-field"); return; }
    String now = append && f.getText() != null && !f.isShowingHintText() ? f.getText().toString() : "";
    Bundle b = new Bundle();
    b.putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, now + text);
    boolean done = f.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, b);
    if (done) {
      Bundle sel = new Bundle();
      sel.putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_START_INT, (now + text).length());
      sel.putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_END_INT, (now + text).length());
      f.performAction(AccessibilityNodeInfo.ACTION_SET_SELECTION, sel);
    }
    res.put("ok", done);
  }

  // Opt-in scroll through accessibility (scrollTo {mode:"a11y"}): the scrollable node under x,y (the
  // deepest one), else the largest scrollable of the active window. No finger, so no fling.
  private void a11yScroll(String dir, float x, float y, JSONObject res) throws Exception {
    AccessibilityNodeInfo root = ua.getRootInActiveWindow();
    if (root == null) { res.put("ok", false); res.put("error", "no-window"); return; }
    AccessibilityNodeInfo[] best = new AccessibilityNodeInfo[1];
    long[] bestArea = new long[] { -1 };
    int[] bestDepth = new int[] { -1 };
    findScrollable(root, x, y, 0, best, bestArea, bestDepth);
    if (best[0] == null && x >= 0) findScrollable(root, -1, -1, 0, best, bestArea, bestDepth);
    if (best[0] == null) { res.put("ok", false); res.put("error", "no-scrollable"); return; }
    boolean done = best[0].performAction("backward".equals(dir) ? AccessibilityNodeInfo.ACTION_SCROLL_BACKWARD : AccessibilityNodeInfo.ACTION_SCROLL_FORWARD);
    Rect r = new Rect(); best[0].getBoundsInScreen(r);
    res.put("ok", done);
    res.put("b", new JSONArray(new int[] { r.left, r.top, r.right, r.bottom }));
    if (!done) res.put("error", "at-end");
  }

  private void findScrollable(AccessibilityNodeInfo n, float x, float y, int depth, AccessibilityNodeInfo[] best, long[] bestArea, int[] bestDepth) {
    if (n == null || depth > 80) return;
    if (n.isScrollable() && n.isVisibleToUser()) {
      Rect r = new Rect(); n.getBoundsInScreen(r);
      long area = (long) r.width() * r.height();
      boolean hit = x >= 0 && r.contains((int) x, (int) y);
      if (x >= 0 ? (hit && depth > bestDepth[0]) : area > bestArea[0]) { best[0] = n; bestArea[0] = area; bestDepth[0] = depth; }
    }
    for (int i = 0; i < n.getChildCount(); i++) findScrollable(n.getChild(i), x, y, depth + 1, best, bestArea, bestDepth);
  }

  private void key(int code) {
    synchronized (inputLock) {
      long t = SystemClock.uptimeMillis();
      ua.injectInputEvent(new KeyEvent(t, t, KeyEvent.ACTION_DOWN, code, 0, 0, KeyCharacterMap.VIRTUAL_KEYBOARD, 0, 0, InputDevice.SOURCE_KEYBOARD), true);
      ua.injectInputEvent(new KeyEvent(t, SystemClock.uptimeMillis(), KeyEvent.ACTION_UP, code, 0, 0, KeyCharacterMap.VIRTUAL_KEYBOARD, 0, 0, InputDevice.SOURCE_KEYBOARD), true);
    }
  }
}
