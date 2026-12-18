// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
// 2.0 Storage Wall slice: readiness rows and header (StorageReadiness.swift).
import Foundation

var fails = 0
func check(_ c: Bool, _ m: String) { if c { print("  ok   \(m)") } else { print("  FAIL \(m)"); fails += 1 } }

print("== storage readiness ==")
let all = StorageReadiness.Measured(extensionApproved: true, fullDiskAccess: true, networkFilter: true,
                                    engineRunning: true, policyLoaded: true, integrationsChecked: true,
                                    storageActive: true, health: "Protected")
var r = StorageReadiness.evaluate(all)
check(r.header == StorageReadiness.protectedHeader, "all verified: the protected header")
check(r.rows.count == 6 && r.rows.allSatisfy { $0.ok }, "six rows, all ok")
check(r.rows.map { $0.title } == ["System extension approved", "Full Disk Access and network filter granted",
                                  "Protection engine running", "Policy loaded", "Agent integrations checked",
                                  "Storage protection active"], "row titles in order")

var m = all; m.integrationsChecked = false
r = StorageReadiness.evaluate(m)
check(r.header == StorageReadiness.protectedHeader, "row 5 (integrations) doesn't gate the header")
check(!r.rows[4].ok && !r.rows[4].detail.isEmpty, "row 5 shows its gap")

m = all; m.policyLoaded = false
r = StorageReadiness.evaluate(m)
check(r.header == "Storage protection isn't active: the policy isn't loaded", "no policy: names the gap")

m = all; m.extensionApproved = nil
r = StorageReadiness.evaluate(m)
check(r.header == "Storage protection status is unknown: Kai hasn't measured whether the system extension is approved", "unmeasured is a gap, not a tick")
check(r.rows[0].detail == "Not measured yet.", "unmeasured says so")

m = all; m.fullDiskAccess = false
r = StorageReadiness.evaluate(m)
check(r.header.contains("Full Disk Access") && r.rows[1].detail.contains("Full Disk Access"), "no FDA named")
m = all; m.networkFilter = false
r = StorageReadiness.evaluate(m)
check(!r.rows[1].ok && r.rows[1].detail.contains("network filter"), "no network filter named")

m = all; m.storageActive = false; m.health = "Incomplete: Kai missed file events"
r = StorageReadiness.evaluate(m)
check(r.header == "Storage protection isn't active: the extension doesn't report it as enforcing", "gap in events: not protected")
check(r.rows[5].detail.contains("Incomplete"), "the health word is shown")

// measure() from heartbeats
let now = Date(timeIntervalSince1970: 1_000_000)
func hb(_ fields: String, ts: Int = 1_000_000) -> Data { "{\(fields),\"ts\":\(ts)}".data(using: .utf8)! }
var mm = StorageReadiness.measure(storageHealth: nil, networkLevel: -1, hooksOK: nil, now: now)
check(mm.extensionApproved == nil && mm.engineRunning == nil && mm.networkFilter == nil, "no heartbeat: nothing measured")
check(StorageReadiness.evaluate(mm).header.hasPrefix("Storage protection status is unknown"), "no heartbeat: not protected")
mm = StorageReadiness.measure(storageHealth: hb("\"es\":\"connected\",\"policy_loaded\":true,\"health\":\"Protected\""),
                              networkLevel: 2, hooksOK: true, now: now)
check(StorageReadiness.evaluate(mm).header == StorageReadiness.protectedHeader, "fresh, connected, loaded, Protected")
mm = StorageReadiness.measure(storageHealth: hb("\"es\":\"connected\",\"policy_loaded\":false,\"health\":\"Starting\""),
                              networkLevel: 2, hooksOK: true, now: now)
check(mm.policyLoaded == false && mm.storageActive == false, "Starting: policy not loaded, not active")
mm = StorageReadiness.measure(storageHealth: hb("\"es\":\"connected\",\"policy_loaded\":true,\"health\":\"Protected\"", ts: 999_000),
                              networkLevel: 2, hooksOK: true, now: now)
check(mm.engineRunning == false && mm.storageActive == false, "stale heartbeat: engine not running")
mm = StorageReadiness.measure(storageHealth: hb("\"es\":\"not_permitted\",\"policy_loaded\":true,\"health\":\"Needs Full Disk Access\""),
                              networkLevel: 2, hooksOK: true, now: now)
check(mm.fullDiskAccess == false && StorageReadiness.evaluate(mm).header.contains("Full Disk Access"), "not permitted: FDA gap")

print(fails == 0 ? "storage readiness: all ok" : "storage readiness: \(fails) failed")
exit(fails == 0 ? 0 : 1)
