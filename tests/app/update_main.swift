// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
// preview.5: when Kai asks macOS to replace an extension, for Files and
// Internet (needed, not needed, turned off, restart, failed), and what the
// app says while an old build runs or the safety valve is on.
import Foundation

var fails = 0
func check(_ ok: Bool, _ name: String) { print(ok ? "  ok   \(name)" : "  FAIL \(name)"); if !ok { fails += 1 } }

for (name, old, new) in [("Files", 50, 52), ("Internet", 33, 34)] {
    print("== app: updating \(name) ==")
    var u = ExtensionUpdate()
    // needed: the running build is too old to say (0), or says an older number
    check(u.tick(running: 0, bundled: new, wanted: { true }, now: 0) == .request && u.phase == .updating, "needed, no build in the heartbeat: asks macOS")
    check(u.tick(running: 0, bundled: new, wanted: { true }, now: 2) == .none, "asks only once")
    u.finished(afterRestart: false, now: 5)
    check(u.phase == .updating && u.tick(running: 0, bundled: new, wanted: { true }, now: 7) == .none && u.phase == .updating,
          "macOS says done, the old build still reports: still Updating")
    check(u.tick(running: nil, bundled: new, wanted: { true }, now: 9) == .none && u.phase == .updating, "no heartbeat during the swap: still Updating")
    check(u.tick(running: new, bundled: new, wanted: { true }, now: 12) == .confirmed(from: 0, to: new) && u.phase == .idle, "the new build's own heartbeat ends it")
    check(u.tick(running: new, bundled: new, wanted: { true }, now: 14) == .none, "confirmed once")
    u = ExtensionUpdate()
    check(u.tick(running: old, bundled: new, wanted: { true }, now: 0) == .request, "needed, an older number: asks")

    // not needed
    for r in [new, new + 1] {
        u = ExtensionUpdate()
        check(u.tick(running: r, bundled: new, wanted: { true }, now: 0) == .none && !u.asked, "not needed: build \(r) running, \(new) in Kai")
    }
    u = ExtensionUpdate()
    check(u.tick(running: old, bundled: 0, wanted: { true }, now: 0) == .none && !u.asked, "Kai carries no such extension: nothing to do")

    // turned off by the user
    u = ExtensionUpdate()
    check(u.tick(running: old, bundled: new, wanted: { false }, now: 0) == .none && !u.asked, "turned off: never asks")
    check(u.tick(running: nil, bundled: new, wanted: { true }, now: 2) == .none && !u.asked, "not running at all: never asks")
    u = ExtensionUpdate(); _ = u.tick(running: old, bundled: new, wanted: { true }, now: 0)
    _ = u.tick(running: old, bundled: new, wanted: { false }, now: 2)
    check(u.phase == .idle, "turned off while updating: Kai stops waiting")

    // approval and restart
    u = ExtensionUpdate(); _ = u.tick(running: old, bundled: new, wanted: { true }, now: 0)
    u.needsApproval()
    check(u.phase == .needsApproval && u.tick(running: old, bundled: new, wanted: { true }, now: 9999) == .none && u.phase == .needsApproval,
          "waiting for approval: as long as it takes")
    u.finished(afterRestart: true, now: 10_000)
    check(u.phase == .restart && u.tick(running: old, bundled: new, wanted: { true }, now: 99_999) == .none && u.phase == .restart, "restart needed: stays until the restart")

    // failed
    u = ExtensionUpdate(); _ = u.tick(running: old, bundled: new, wanted: { true }, now: 0)
    u.failed("declined")
    check(u.phase == .failed("declined") && u.tick(running: old, bundled: new, wanted: { true }, now: 5) == .none, "failed: no second request in this launch")
    var next = ExtensionUpdate()
    check(next.tick(running: old, bundled: new, wanted: { true }, now: 0) == .request, "the next launch tries again")
    u = ExtensionUpdate(); _ = u.tick(running: old, bundled: new, wanted: { true }, now: 0)
    u.finished(afterRestart: false, now: 5)
    _ = u.tick(running: old, bundled: new, wanted: { true }, now: 66)
    check(u.phase == .failed(ExtensionUpdate.notConfirmed), "macOS says done but the old build keeps running: failed, not done")
    check(u.tick(running: new, bundled: new, wanted: { true }, now: 90) == .confirmed(from: old, to: new) && u.phase == .idle, "a late heartbeat still ends it")
    var idle = ExtensionUpdate(); idle.failed("x"); idle.finished(afterRestart: true, now: 1)
    check(idle.phase == .idle, "macOS's answers to other requests don't count")
}

print("== app: never On or Protected with an old build, or while recording only ==")
let agents = [AgentReading(name: "claude", title: "Claude Code", connected: true)]
func words(_ f: WallReading, _ n: WallReading) -> (ProtectionSummary, String) {
    let s = ProtectionSummary.make(ProtectionInputs(files: f, internet: n, agents: agents))
    return (s, ([s.title, s.health] + s.rows.map(\.line)).joined(separator: "\n"))
}
let ok = WallReading.running(level: 2), rec = WallReading.running(level: 1)
check(words(ok, rec).0.health == "Protected", "both current: Protected")
for (n, f, i) in [("the safety valve", WallReading.limited, rec), ("Files updating", .updating, rec), ("Files waiting for a restart", .restartToUpdate, rec),
                  ("old Files", .oldBuild, rec), ("Files waiting for approval", .needsApproval, rec),
                  ("Internet updating", ok, .updating), ("Internet waiting for a restart", ok, .restartToUpdate), ("old Internet", ok, .oldBuild)] {
    let (s, t) = words(f, i)
    check(s.needsAttention && s.health != "Protected" && !t.contains("Protected"), "\(n): not Protected (\(s.title) / \(s.health))")
    if f != ok { check(!t.contains("Files: On"), "\(n): Files isn't On") }
}
check(words(.updating, rec).1.contains("Files: Updating"), "Updating")
check(words(ok, .restartToUpdate).1.contains("Internet: Restart your Mac to finish updating"), "Restart your Mac to finish updating")
let approve = words(.needsApproval, rec).0.rows.filter { $0.fix != nil }
check(approve.count == 1 && approve[0].value == "Needs approval" && approve[0].fix == .approveExtension, "Needs approval: one Fix button")
check(words(.limited, rec).1.contains("Your secrets are still blocked"), "limited: says secrets are still blocked")

func header(_ build: String, valve: String, health: String, bundled: Int) -> String {
    let j = #"{"ts":\#(Int(Date().timeIntervalSince1970)),"es":"connected","policy_loaded":true,"health":"\#(health)",\#(build)"valve":{"mode":"\#(valve)"}}"#
    return StorageReadiness.evaluate(StorageReadiness.measure(storageHealth: Data(j.utf8), networkLevel: 1, hooksOK: true, bundledBuild: bundled)).header
}
check(StorageReadiness.isProtectedHeader(header(#""build":"52","#, valve: "protect", health: "Protected", bundled: 52)), "Repair: current build is protected")
check(header("", valve: "protect", health: "Protected", bundled: 52) == StorageReadiness.oldBuildHeader, "Repair: build 50 (no number) is an old build")
check(header(#""build":"52","#, valve: "degraded", health: "Protected", bundled: 52) == StorageReadiness.protectedHeader, "Repair: slow checks, still protected")
print(fails == 0 ? "all passed" : "\(fails) failed"); exit(fails == 0 ? 0 : 1)
