// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// Numbers and lists the redesigned screens show, all derived from the audit
// log events the app already follows. Nothing here is stored separately.
import Foundation
import KaiCore

extension AppModel {
    private var weekEvents: [AuditEvent] {
        let cutoff = Date().addingTimeInterval(-7 * 24 * 3600)
        return events.filter { ($0.date ?? .distantPast) >= cutoff }
    }

    /// Actions stopped in the last 7 days (hooks, gateway and network wall).
    var blockedThisWeek: Int { weekEvents.filter(\.isBlock).count }

    /// Prompts or requests Kai cleaned (redacted / replaced) in the last 7 days.
    var cleanedThisWeek: Int {
        weekEvents.filter { $0.decision == "redact" || $0.decision == "replace" }.count
    }

    /// Hosts the network wall recorded, most recent first.
    var reachedHosts: [ReachedHost] {
        ReachedHost.group(events, allowed: Set(policy?.egressAllow ?? []))
    }

    /// Spec §2: Activity's weekly line, from the per-day counters (last 7 days).
    var weeklyLine: String {
        var stopped = 0
        let f = DateFormatter(); f.dateFormat = "yyyy-MM-dd"
        for d in 0..<7 {
            let day = f.string(from: Date().addingTimeInterval(-Double(d) * 86400))
            stopped += Int(kai_daily_count(day, CChar(UInt8(ascii: "s")))) + Int(kai_daily_count(day, CChar(UInt8(ascii: "b"))))
        }
        return "This week: \(stopped) action\(stopped == 1 ? "" : "s") stopped"
    }

    /// What deserves a line in the menu: things Kai stopped or cleaned.
    /// Prompt-injection suspicions and noticed hosts are signals, not
    /// incidents; they stay on the Activity page.
    var importantEvents: [AuditEvent] {
        // a block of a kept-blocked host shows too (with Unblock); telemetry and the QUIC fallback don't
        AuditEvent.droppingAllowedBlocks(events).filter { ($0.isBlock || $0.decision == "redact" || $0.decision == "replace")
            && (!$0.isSilent || $0.isKeptBlocked) && !$0.isGrant && !$0.isKaiSelfBlock }
    }

    /// Identical incidents collapsed with a count, for the menu's Recent list.
    var importantEventGroups: [EventGroup] {
        var order: [String] = []
        var map: [String: [AuditEvent]] = [:]
        for e in importantEvents {
            let key = e.isStorage ? e.causeKey : "\(e.agentName)|\(e.rule)|\(e.target ?? "")|\(e.decision)"
            if map[key] == nil { order.append(key) }
            map[key, default: []].append(e)
        }
        return order.map { k in EventGroup(event: map[k]!.first!, count: map[k]!.reduce(0) { $0 + $1.tries }) }
    }

    /// Prompt-injection suspicions in the last 7 days (shown in Activity).
    var suspicionsThisWeek: Int {
        events.filter { $0.detail.hasPrefix("possible prompt injection") }.count
    }

    /// A hook block that is still "fresh" (last 30 s), shown as a notice card.
    /// Wall blocks (storage, network) are left out: each stages its own
    /// decision card in Needs you, so showing them here would double up.
    /// Batch 2: the popover's value line, from meaningful events today only
    /// (telemetry, remembered blocks and the QUIC fallback never count).
    var valueLine: String {
        // Fix 1: from the per-day counter written with each audit record, not
        // the 300-event buffer this app keeps for display.
        let n = stoppedTodayCount
        // Step 6: "N actions stopped today" (a redaction is cleaned, not stopped)
        return n == 0 ? "Nothing stopped today" : "\(n) action\(n == 1 ? "" : "s") stopped today"
    }

    var stoppedTodayCount: Int {
        var s: Int32 = 0, b: Int32 = 0
        kai_daily_counts(nil, &s, &b)
        return Int(s + b)
    }

    /// Today's stops, repeats collapsed, newest first: the list the value line
    /// opens (from the events this app holds; older ones are in Activity).
    var stoppedTodayGroups: [EventGroup] {
        importantEventGroups.filter { g in
            g.event.isBlock && (g.event.date.map { Calendar.current.isDateInToday($0) } ?? false)
        }
    }

    /// Today's most repeated stopped item, when it repeated (exact, from the log).
    var topToday: (item: String, count: Int)? {
        var buf = [CChar](repeating: 0, count: 256)
        var n: Int32 = 0
        guard kai_daily_top(&buf, buf.count, &n) == 1 else { return nil }
        // only when one item dominates: at least 5 times and half of today's stops
        var s: Int32 = 0, b: Int32 = 0
        kai_daily_counts(nil, &s, &b)
        guard n >= 5, Int(n) * 2 >= Int(s + b) else { return nil }
        return (String(cString: buf), Int(n))
    }

    var freshBlock: AuditEvent? {
        guard let t = lastBlockAt, Date().timeIntervalSince(t) < 30 else { return nil }
        return events.first {
            $0.isBlock && !$0.isStorage && !$0.isNetwork &&
                ($0.date.map { Date().timeIntervalSince($0) < 30 } ?? false)
        }
    }

    /// Allow a destination the wall noticed: a host name, or for a connection
    /// with no name the exact address and port (e.g. 203.0.113.5:22).
    func allowHost(_ host: String) {
        add("egress_allow", host)
    }
}
