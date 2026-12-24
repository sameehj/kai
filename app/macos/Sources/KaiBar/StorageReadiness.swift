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
        var valve: String = "protect"     // safety valve: protect / degraded / stuck (ship-live §1)
        var valveUntil: Double = 0        // when full checks are back (degraded), 0 unknown
        var valveNumbers: String = ""     // the last degrade's reason and numbers, for diagnostics
        var oldBuild: Bool = false        // older than the extension in this Kai.app
        var appMissing: Bool = false      // the extension saw no app heartbeat for 30 s
        var authP50: Double? = nil        // rolling 60 s AUTH response time, ms
        var authP99: Double? = nil
        init(extensionApproved: Bool? = nil, fullDiskAccess: Bool? = nil, networkFilter: Bool? = nil,
             engineRunning: Bool? = nil, policyLoaded: Bool? = nil, integrationsChecked: Bool? = nil,
             storageActive: Bool? = nil, health: String = "") {
            self.extensionApproved = extensionApproved; self.fullDiskAccess = fullDiskAccess
            self.networkFilter = networkFilter; self.engineRunning = engineRunning
            self.policyLoaded = policyLoaded; self.integrationsChecked = integrationsChecked
            self.storageActive = storageActive; self.health = health
        }
    }

    /// What a row says: verified by a measurement, measured and not true, or
    /// not measured. Unknown never reads as verified.
    enum Check: String, Equatable { case verified, notVerified = "not verified", unknown }

    struct Row: Equatable {
        let title: String
        let check: Check
        let detail: String     // what's missing, plainly; "" when verified
        /// The System Settings page that fixes this row; nil when there's none
        /// (Repair in Kai, or nothing to open).
        var link: String? = nil
        var ok: Bool { check == .verified }
    }

    /// Deep links into System Settings for the rows.
    enum Link {
        static let extensions = "x-apple.systempreferences:com.apple.LoginItems-Settings.extension"
        static let fullDiskAccess = "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"
        static let networkFilter = "x-apple.systempreferences:com.apple.NetworkExtensionSettingsUI.NESettingsUIExtension"
    }

    static let protectedHeader = "Your keys, logins and agents' configuration are protected"
    /// The safety valve fired (or the app was missing): amber, and the critical files are still denied.
    static let degradedHeader = "Kai limited itself. Your secrets are still blocked; some other checks only record."
    static let stuckHeader = degradedHeader + " It happened three times today, so it lasts until tomorrow."
    static let oldBuildHeader = "An old version of Files protection is still running. Open Kai to finish updating."
    /// " Full checks are back at 14:32.", or "" when the time isn't known.
    static func backAt(_ until: Double) -> String {
        guard until > 0 else { return "" }
        let t = DateFormatter.localizedString(from: Date(timeIntervalSince1970: until), dateStyle: .none, timeStyle: .short)
        return " Full checks are back at \(t)."
    }
    /// The Files row: that Kai limited itself, and when it will be back.
    static func limitedText(valve: String, until: Double) -> String {
        let s = "Kai limited itself. Your secrets are still blocked."
        switch valve {
        case "degraded": return s + backAt(until)
        case "stuck": return s + " Full checks are back tomorrow."
        default: return s + " Full checks are back when Kai's app is running."
        }
    }
    static func isProtectedHeader(_ h: String) -> Bool { h == protectedHeader }
    /// Rows 1-4 and 6 gate the header; row 5 (agent integrations) is shown but doesn't.
    static let requiredRows = [0, 1, 2, 3, 5]

    static func check(_ v: Bool?) -> Check { v == true ? .verified : v == false ? .notVerified : .unknown }

    /// The six rows, in order, from measured state only.
    static func rows(_ m: Measured) -> [Row] {
        func row(_ title: String, _ v: Bool?, _ missing: String, _ link: String?) -> Row {
            let c = check(v)
            return Row(title: title, check: c, detail: c == .verified ? "" : (c == .unknown ? "Not measured yet." : missing),
                       link: c == .verified ? nil : link)
        }
        let fdaAndFilter: Bool? = {
            if m.fullDiskAccess == false || m.networkFilter == false { return false }
            if m.fullDiskAccess == nil || m.networkFilter == nil { return nil }
            return true
        }()
        let fdaMissing = m.fullDiskAccess == false ? "Grant Kai Full Disk Access in System Settings." : ""
        let netMissing = m.networkFilter == false ? "Turn on Kai's network filter." : ""
        // Full Disk Access first: storage protection can't start without it.
        let fdaLink = m.fullDiskAccess == true && m.networkFilter != true ? Link.networkFilter : Link.fullDiskAccess
        return [
            row("System extension approved", m.extensionApproved,
                "Approve Kai's extension in System Settings → Login Items & Extensions.", Link.extensions),
            row("Full Disk Access and network filter granted", fdaAndFilter,
                [fdaMissing, netMissing].filter { !$0.isEmpty }.joined(separator: " "), fdaLink),
            row("Protection engine running", m.engineRunning, "Kai's storage extension isn't running.", Link.extensions),
            row("Policy loaded", m.policyLoaded, "The extension is starting and hasn't loaded a policy.", nil),
            row("Agent integrations checked", m.integrationsChecked, "An agent's hooks didn't answer their test.", nil),
            row("Storage protection active", m.storageActive,
                m.health.isEmpty ? "Storage protection isn't enforcing." : "Storage protection: \(m.health).", nil),
        ]
    }

    /// The header, a pure function of the rows: the protected sentence only
    /// when rows 1-4 and 6 are all verified. Otherwise it names the first gap
    /// ("Storage protection isn't active: Full Disk Access isn't granted"),
    /// or says the state is unknown when that gap wasn't measured.
    static func header(_ rows: [Row], _ m: Measured? = nil) -> String {
        guard rows.count == 6 else { return "Storage protection status is unknown" }
        if m?.oldBuild == true { return oldBuildHeader }
        guard let gap = requiredRows.first(where: { rows[$0].check != .verified }) else {
            if m?.valve == "stuck" { return stuckHeader }
            if m?.valve == "degraded" { return degradedHeader + backAt(m?.valveUntil ?? 0) }
            if m?.appMissing == true { return degradedHeader }
            return protectedHeader
        }
        if rows[gap].check == .unknown {
            return "Storage protection status is unknown: Kai hasn't measured " + unmeasuredName(gap)
        }
        return "Storage protection isn't active: " + gapName(gap, m)
    }

    /// The six rows, in order, and the header.
    static func evaluate(_ m: Measured) -> (header: String, rows: [Row]) {
        let r = rows(m)
        return (header(r, m), r)
    }

    private static func gapName(_ i: Int, _ m: Measured?) -> String {
        switch i {
        case 0: return "the system extension isn't approved"
        case 1:
            if m?.fullDiskAccess == false && m?.networkFilter == false { return "Full Disk Access and the network filter aren't granted" }
            if m?.networkFilter == false { return "the network filter isn't on" }
            if m?.fullDiskAccess == false { return "Full Disk Access isn't granted" }
            return "Full Disk Access or the network filter isn't granted"
        case 2: return "the protection engine isn't running"
        case 3: return "the policy isn't loaded"
        default: return "the extension doesn't report it as enforcing"
        }
    }

    private static func unmeasuredName(_ i: Int) -> String {
        switch i {
        case 0: return "whether the system extension is approved"
        case 1: return "Full Disk Access and the network filter"
        case 2: return "whether the protection engine is running"
        case 3: return "whether the policy is loaded"
        default: return "whether storage protection is enforcing"
        }
    }

    /// One line per row, for Repair and copied diagnostics.
    static func lines(_ r: (header: String, rows: [Row]), _ m: Measured? = nil) -> [String] {
        var extra: [String] = []
        if let m {   // Copy diagnostics: the valve's numbers (never a path or a process)
            let lat = [m.authP50.map { String(format: "p50 %.2f ms", $0) }, m.authP99.map { String(format: "p99 %.2f ms", $0) }]
                .compactMap { $0 }.joined(separator: ", ")
            extra.append("Safety valve: \(m.valve)" + (lat.isEmpty ? "" : "; file checks over the last minute: \(lat)") +
                         (m.valveNumbers.isEmpty ? "" : "; last pause: \(m.valveNumbers)"))
            if m.appMissing { extra.append("Kai's app wasn't running: secrets were blocked, some other checks only recorded.") }
        }
        let head = r.header.hasSuffix(".") ? r.header : r.header + "."
        return [head] + extra + r.rows.map { row in
            let mark = row.check == .verified ? "✓ " : row.check == .unknown ? "? " : "✗ "
            return mark + row.title + (row.check == .unknown ? " (unknown)" : "") + (row.detail.isEmpty ? "" : ": " + row.detail)
        }
    }

    /// Row 5 from the agents' last hook test (kai status): false when an
    /// installed agent's hook failed, true when at least one answered and
    /// none failed, nil when nothing was tested.
    static func hooksOK(_ agents: [(installed: Bool, working: Bool?)]) -> Bool? {
        let tested = agents.filter { $0.installed && $0.working != nil }
        if tested.contains(where: { $0.working == false }) { return false }
        return tested.isEmpty ? nil : true
    }

    /// The storage extension's heartbeat (/tmp/kai-storage-health.json) and the
    /// network wall's level, into measured facts. A heartbeat older than
    /// `staleAfter` seconds means the engine isn't running.
    static func measure(storageHealth json: Data?, networkLevel: Int, hooksOK: Bool?,
                        bundledBuild: Int = 0, now: Date = Date(), staleAfter: TimeInterval = 20) -> Measured {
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
        m.storageActive = fresh && (health == "Protected" || health == "Limited")   // Limited: the header says so
        m.oldBuild = fresh && bundledBuild > 0 && (Int(obj["build"] as? String ?? "") ?? 0) < bundledBuild
        if fresh, let v = obj["valve"] as? [String: Any] {
            m.valve = v["mode"] as? String ?? "protect"
            m.valveUntil = (v["degraded_until"] as? NSNumber)?.doubleValue ?? 0
            let reason = v["last_reason"] as? String ?? ""
            if !reason.isEmpty {
                let p99 = (v["last_p99_ms"] as? NSNumber)?.doubleValue ?? 0
                let cpu = (v["last_cpu_pct"] as? NSNumber)?.doubleValue ?? 0
                let n = (v["degrades_today"] as? NSNumber)?.intValue ?? 0
                m.valveNumbers = String(format: "%@ (p99 %.1f ms, CPU %.0f%%), %d today", reason, p99, cpu, n)
            }
        }
        if fresh { m.appMissing = obj["app_missing"] as? Bool ?? false }
        if fresh, ((obj["auth_count_60s"] as? NSNumber)?.intValue ?? 0) > 0 {
            m.authP50 = (obj["auth_p50_ms"] as? NSNumber)?.doubleValue
            m.authP99 = (obj["auth_p99_ms"] as? NSNumber)?.doubleValue
        }
        return m
    }
}
