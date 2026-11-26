// dragon-axd: resident iOS Simulator accessibility reader for Dragon Browser 1.11.
//
// One process per simulator UDID. Reads one JSON request per line on stdin and
// writes one JSON answer per line on stdout. Exits when stdin closes, so it
// cannot outlive the bridge that spawned it.
//
//   {"id":1,"op":"describe"}  -> {"id":1,"ok":true,"ms":12.3,"tree":[...]}
//   {"id":2,"op":"ping"}      -> {"id":2,"ok":true}
//   {"id":3,"op":"point","x":201,"y":60} -> the element at that point, any process
//
// The tree is the same JSON AXe 2.x `describe-ui` prints (both come from
// FBAccessibilityElement.serialize with nestedFormat), so the Dragon
// normaliser reads either. Built at first use against AXe's bundled
// FBSimulatorControl/FBControlCore (MIT, Meta); any build or load failure
// makes Dragon fall back to spawning `axe describe-ui`.

import Foundation
import FBControlCore
import FBSimulatorControl

let outLock = NSLock()
func emit(_ obj: [String: Any]) {
  let safe = JSONSerialization.isValidJSONObject(obj) ? obj : ["id": obj["id"] ?? NSNull(), "ok": false, "error": "unserialisable result", "code": "AXD_ENCODE"]
  guard let d = try? JSONSerialization.data(withJSONObject: safe, options: []) else { return }
  outLock.lock()
  FileHandle.standardOutput.write(d)
  FileHandle.standardOutput.write(Data([0x0a]))
  outLock.unlock()
}
func die(_ msg: String, _ code: Int32) -> Never {
  FileHandle.standardError.write((msg + "\n").data(using: .utf8)!)
  exit(code)
}

var udidArg: String?
var argIt = CommandLine.arguments.dropFirst().makeIterator()
while let a = argIt.next() {
  if a == "--udid" { udidArg = argIt.next() }
  else if a == "--version" { print("dragon-axd 1"); exit(0) }
}
guard let udid = udidArg, udid.range(of: "^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$", options: .regularExpression) != nil else {
  die("usage: dragon-axd --udid <UDID>", 64)
}

FBSimulatorControlFrameworkLoader.essentialFrameworks.loadPrivateFrameworksOrAbort()
FBSimulatorControlFrameworkLoader.accessibilityFrameworks.loadPrivateFrameworksOrAbort()

let control: FBSimulatorControl
do {
  control = try FBSimulatorControl.withConfiguration(FBSimulatorControlConfiguration(deviceSetPath: nil, logger: nil, reporter: nil))
} catch {
  die("AXD_INIT: \(error)", 70)
}
guard let simulator = control.set.simulator(withUDID: udid) else { die("AXD_NO_SIMULATOR: \(udid)", 66) }
let commands = FBSimulatorAccessibilityCommands.commands(with: simulator)
let options = FBAccessibilityRequestOptions(nestedFormat: true)

actor Reader {
  var bootstrapped = false
  func describe() async throws -> Any {
    let element: FBAccessibilityElement
    do { element = try await commands.accessibilityElementForFrontmostApplication(bootstrap: !bootstrapped) }
    catch { bootstrapped = false; throw error } // the next read bootstraps again
    bootstrapped = true
    defer { element.close() }
    return try element.serialize(with: options).elements
  }
  // The element at a point, whatever process draws it (a SpringBoard banner over the app).
  func describe(x: Double, y: Double) async throws -> Any {
    let element = try await commands.accessibilityElement(at: CGPoint(x: x, y: y))
    defer { element.close() }
    return try element.serialize(with: options).elements
  }
}
let reader = Reader()

emit(["ready": true, "udid": udid, "pid": Int(getpid())])

Task.detached {
  while let line = readLine(strippingNewline: true) {
    guard let data = line.data(using: .utf8),
          let req = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
      emit(["ok": false, "error": "bad request", "code": "AXD_BAD_REQUEST"]); continue
    }
    let id = req["id"] ?? NSNull()
    switch req["op"] as? String {
    case "ping":
      emit(["id": id, "ok": true])
    case "describe":
      let t0 = DispatchTime.now().uptimeNanoseconds
      do {
        let tree = try await reader.describe()
        let ms = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1e6
        emit(["id": id, "ok": true, "ms": ms, "tree": tree])
      } catch {
        emit(["id": id, "ok": false, "error": String(describing: error), "code": "AXD_DESCRIBE"])
      }
    case "point":
      let x = (req["x"] as? NSNumber)?.doubleValue ?? -1, y = (req["y"] as? NSNumber)?.doubleValue ?? -1
      do {
        let tree = try await reader.describe(x: x, y: y)
        emit(["id": id, "ok": true, "tree": tree])
      } catch {
        emit(["id": id, "ok": false, "error": String(describing: error), "code": "AXD_POINT"])
      }
    default:
      emit(["id": id, "ok": false, "error": "unknown op", "code": "AXD_BAD_OP"])
    }
  }
  exit(0)
}
dispatchMain()
