// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// 2.0 Storage Wall slice: the readiness rows the Repair panel shows, from
// MEASURED state only (the storage extension's heartbeat, the network wall's
// heartbeat, the hook check). Nothing is inferred from configuration: a fact
// that wasn't measured is a gap, never a tick. Foundation only, so
// tests/app/storage_main.swift compiles it on its own.
import Foundation

enum StorageReadiness {
    /// What was measured. nil = not measured (shown as a gap).
    struct Measured: Equatable {
        var extensionApproved: Bool?      // the extension ran (a heartbeat exists)
        var fullDiskAccess: Bool?         // es_new_client didn't answer NOT_PERMITTED
        var networkFilter: Bool?          // the network wall's heartbeat is fresh
        var engineRunning: Bool?          // the storage heartbeat is fresh
        var policyLoaded: Bool?           // the extension reports a loaded policy
        var integrationsChecked: Bool?    // the agents' hooks answered their test
        var storageActive: Bool?          // health "Protected" (enforcing, no gap, not paused)
        var health: String = ""           // the extension's own health word
        init(extensionApproved: Bool? = nil, fullDiskAccess: Bool? = nil, networkFilter: Bool? = nil,
             engineRunning: Bool? = nil, policyLoaded: Bool? = nil, integrationsChecked: Bool? = nil,
             storageActive: Bool? = nil, health: String = "") {
            self.extensionApproved = extensionApproved; self.fullDiskAccess = fullDiskAccess
            self.networkFilter = networkFilter; self.engineRunning = engineRunning
            self.policyLoaded = policyLoaded; self.integrationsChecked = integrationsChecked
            self.storageActive = storageActive; self.health = health
        }
    }

    struct Row: Equatable {
        let title: String
        let ok: Bool
        let detail: String     // what's missing, plainly; "" when ok
    }

    static let protectedHeader = "Your keys, logins and agent settings are protected"

    /// The six rows, in order, and the header. The header claims protection
    /// only when rows 1-4 and 6 are verified; otherwise it names the first gap.
    static func evaluate(_ m: Measured) -> (header: String, rows: [Row]) {
        func row(_ title: String, _ v: Bool?, _ missing: String) -> Row {
            Row(title: title, ok: v == true, detail: v == true ? "" : (v == nil ? "Not measured yet." : missing))
        }
        let fdaAndFilter: Bool? = {
            if m.fullDiskAccess == false || m.networkFilter == false { return false }
            if m.fullDiskAccess == nil || m.networkFilter == nil { return nil }
            return true
        }()
        let fdaMissing = m.fullDiskAccess == false ? "Grant Kai Full Disk Access in System Settings." : ""
        let netMissing = m.networkFilter == false ? "Turn on Kai's network filter." : ""
        let rows = [
            row("System extension approved", m.extensionApproved,
                "Approve Kai's extension in System Settings → Privacy & Security."),
            row("Full Disk Access and network filter granted", fdaAndFilter,
                [fdaMissing, netMissing].filter { !$0.isEmpty }.joined(separator: " ")),
            row("Protection engine running", m.engineRunning, "Kai's storage extension isn't running."),
            row("Policy loaded", m.policyLoaded, "The extension is starting and hasn't loaded a policy."),
            row("Agent integrations checked", m.integrationsChecked, "An agent's hooks didn't answer their test."),
            row("Storage protection active", m.storageActive,
                m.health.isEmpty ? "Files protection isn't enforcing." : "Files protection: \(m.health)."),
        ]
        let required = [0, 1, 2, 3, 5]
        if let gap = required.first(where: { !rows[$0].ok }) {
            return ("Not protected yet: \(gapName(rows[gap].title))", rows)
        }
        return (protectedHeader, rows)
    }

    private static func gapName(_ title: String) -> String {
        switch title {
        case "System extension approved": return "the system extension isn't approved"
        case "Full Disk Access and network filter granted": return "Full Disk Access or the network filter isn't granted"
        case "Protection engine running": return "the protection engine isn't running"
        case "Policy loaded": return "the policy isn't loaded"
        default: return "storage protection isn't active"
        }
    }

    /// The storage extension's heartbeat (/tmp/kai-storage-health.json) and the
    /// network wall's level, into measured facts. A heartbeat older than
    /// `staleAfter` seconds means the engine isn't running.
    static func measure(storageHealth json: Data?, networkLevel: Int, hooksOK: Bool?,
                        now: Date = Date(), staleAfter: TimeInterval = 20) -> Measured {
        var m = Measured()
        m.networkFilter = networkLevel >= 1 ? true : (networkLevel == 0 ? false : nil)
        m.integrationsChecked = hooksOK
        guard let json, let obj = try? JSONSerialization.jsonObject(with: json) as? [String: Any] else {
            return m   // no heartbeat: nothing about the extension is measured
        }
        let ts = (obj["ts"] as? NSNumber)?.doubleValue ?? 0
        let fresh = now.timeIntervalSince1970 - ts <= staleAfter
        m.extensionApproved = true               // macOS only runs an approved extension
        m.fullDiskAccess = (obj["es"] as? String).map { $0 != "not_permitted" }
        m.engineRunning = fresh && (obj["es"] as? String) == "connected"
        m.policyLoaded = fresh ? (obj["policy_loaded"] as? Bool) : nil
        let health = obj["health"] as? String ?? ""
        m.health = health
        m.storageActive = fresh && health == "Protected"
        return m
    }
}
