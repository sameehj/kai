// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// Nov 2: card text. "Needs you" requests that would turn protection down, in
// plain words with the real requester (the raw rule behind Details), merged
// when identical; and the plain-text brief each card's copy icon puts on the
// clipboard, ready to paste into an agent. Never secret values or file
// contents: audit records hold only redacted excerpts, and the brief leaves
// even those out. Foundation only (tests/app/cardtext_main.swift).
import Foundation

enum PolicyWords {
    /// What a rule check does, for "stop <...>".
    private static let checks: [String: String] = [
        "file_contents": "checking file contents for secrets",
        "secret": "checking commands for secrets",
        "prompt": "checking your prompts for secrets",
        "prompt_secret": "checking your prompts for secrets",
        "upload": "stopping commands that upload files",
        "curl_upload": "stopping curl and wget uploads",
        "netcat": "stopping netcat connections",
        "remote_scp": "stopping scp copies to other machines",
        "pipe_to_shell": "stopping downloads piped into a shell",
        "protected_path": "protecting your keys and credentials",
    ]
    private static let losses: [String: String] = [
        "file_contents": "Agents could read files that hold secrets (keys, tokens, .env) without Kai checking them.",
        "secret": "Commands carrying secrets would run without Kai checking them.",
        "prompt": "Secrets typed into prompts would reach the model unchecked.",
        "prompt_secret": "Secrets typed into prompts would reach the model unchecked.",
    ]

    /// "add exempt file_contents" -> "Something wants Kai to stop checking file contents for secrets."
    static func plain(_ summary: String) -> String {
        let w = summary.split(separator: " ").map(String.init)
        if w.count >= 3, w[0] == "add", w[1] == "exempt" {
            return "Something wants Kai to stop \(checks[w[2]] ?? "applying one of its checks (\(w[2].replacingOccurrences(of: "_", with: " ")))")."
        }
        if summary.hasPrefix("set egress") { return "Something wants Kai to stop blocking unknown Internet destinations." }
        if summary.hasPrefix("set storage") { return "Something wants Kai to stop protecting files." }
        if w.count >= 3, w[0] == "remove", w[1] == "protect" {
            return "Something wants Kai to stop protecting \(w[2...].joined(separator: " "))."
        }
        if summary.hasPrefix("set on_") { return "Something wants Kai to warn instead of stopping an action." }
        return "Something wants to turn Kai's protection down."
    }

    /// One line: what turning protection down would lose.
    static func loses(_ summary: String) -> String {
        let w = summary.split(separator: " ").map(String.init)
        if w.count >= 3, w[0] == "add", w[1] == "exempt", let l = losses[w[2]] { return l }
        if summary.hasPrefix("set egress") { return "Agents could connect anywhere without Kai asking." }
        if w.count >= 3, w[0] == "remove", w[1] == "protect" { return "Agents could open \(w[2...].joined(separator: " ")) unchecked." }
        return "Kai would check less than it does now."
    }

    /// "kai(5012) <- zsh(5001) <- claude(4990)" -> "Claude Code, using the kai command".
    static func requester(_ chain: String) -> String {
        let names = chain.components(separatedBy: " <- ").compactMap { p -> String? in
            guard let i = p.firstIndex(of: "("), i > p.startIndex else { return nil }
            return String(p[..<i]).trimmingCharacters(in: .whitespaces)
        }
        guard let first = names.first else { return "Unknown requester" }
        let agents: [(String, String)] = [("claude", "Claude Code"), ("codex", "Codex"), ("cursor", "Grok Build")]
        let agent = names.dropFirst().lazy.compactMap { n in agents.first { n.lowercased().hasPrefix($0.0) }?.1 }.first
        if first == "Kai" && agent == nil { return "You, in the Kai app" }
        if first == "kai" {
            return agent.map { "\($0), using the kai command" } ?? "You or a program, using the kai command in a terminal"
        }
        if let agent { return agent }
        return "Unknown requester"
    }

    /// Identical requests (same change) merge into one card.
    static func merge(_ items: [(id: String, summary: String)]) -> [(summary: String, ids: [String])] {
        var order: [String] = []
        var ids: [String: [String]] = [:]
        for it in items {
            if ids[it.summary] == nil { order.append(it.summary) }
            ids[it.summary, default: []].append(it.id)
        }
        return order.map { ($0, ids[$0] ?? []) }
    }
}

enum CardText {
    private static let when: DateFormatter = { let f = DateFormatter(); f.dateFormat = "yyyy-MM-dd HH:mm"; return f }()

    /// The reason in plain words: what follows "...: " up to the advice to the agent.
    /// preview.2: a stopped Kai component's record ("Kai stopped <who> changing
    /// <kind>: <rule>. Evidence: …") as the Why line: which kind of file and
    /// why. Older records without a rule keep their kind ("a file your rules
    /// protect") and say what the rule is for. nil when it isn't one.
    static func componentWhy(_ detail: String) -> String? {
        guard detail.hasPrefix("Kai stopped "), detail.contains(" Evidence: ") else { return nil }
        var d = detail
        if let r = d.range(of: " Evidence: ") { d = String(d[..<r.lowerBound]) }
        var rest: Substring? = nil
        for verb in [" changing ", " reading "] {
            if let r = d.range(of: verb) { rest = d[r.upperBound...]; break }
        }
        guard var body = rest.map(String.init) else { return nil }
        if body.hasSuffix(".") { body.removeLast() }
        if let c = body.range(of: ": ") {
            return "it touched \(body[..<c.lowerBound]). Kai's rule: \(body[c.upperBound...])."
        }
        return "it touched \(body). Kai's rule: a Kai tool an agent runs gets no more access than the agent."
    }

    static func why(_ detail: String) -> String {
        var d = detail
        if let r = d.range(of: ": ") { d = String(d[r.upperBound...]) }
        // preview.2: " Evidence:" ends the why (Kai-component records read
        // "…changing <kind>: <rule>. Evidence: Confirmed …")
        for cut in [" Don't retry", " (Kai decision", " If this was intended", " Evidence:"] {
            if let r = d.range(of: cut) { d = String(d[..<r.lowerBound]) }
        }
        d = d.trimmingCharacters(in: .whitespaces)
        if d.hasSuffix(".") { d.removeLast() }
        return d
    }

    /// The brief a card's copy icon copies. No secret values, no file contents.
    /// 0.5.3 §1.1: one plain-text record (CopyText.stop).
    static func brief(_ e: AuditEvent, sessionName: String?, project: String? = nil) -> String {
        CopyText.stop(e, session: sessionName, project: project)
    }

    /// The brief an Activity row / record sheet copies: what the screen shows,
    /// as plain text. Paths and program names only, never file contents.
    static func brief(_ e: TimelineEvent, session: String, project: String? = nil) -> String {
        var lines = [CopyText.header, "Time: \(CopyText.iso(e.ts))", "Agent: \(e.agent.isEmpty ? "—" : ActivityFeed.agentTitle(e.agent))",
                     "Session: \(session)"]
        if e.kind == .command || e.kind == .tool {
            if !e.object.isEmpty { lines.append("Program: \(e.object)") }
        } else if e.isConnection {
            if !e.object.isEmpty { lines.append("Site: \(e.site ?? e.object)") }
        } else {
            let full = e.fullPath.split(separator: "\n").first.map(String.init) ?? ""
            let p = !full.isEmpty && full.hasPrefix("/") ? CopyText.path(full, project: project) : e.object
            if !p.isEmpty { lines.append("Path: \(p)") }
        }
        lines.append("Action: \(e.title)")
        lines.append("Decision: \(e.outcome)")
        if !e.why.isEmpty { lines.append("Why: \(e.why)") }
        lines.append("Evidence: \(CopyText.label(e.evidenceLevel.isEmpty ? e.evidence : e.evidenceLevel))")
        lines.append("Event ID: \(e.stopEventID ?? e.id)")
        return CopyText.clean(lines)
    }

    /// The brief an evidence sheet copies: the record and its examples.
    static func brief(_ i: ActivityItem) -> String {
        var lines = ["What happened: \(i.title)"]
        if !i.explanation.isEmpty { lines.append("Details: \(i.explanation)") }
        lines += ["Outcome: \(i.outcome)", "Agent: \(i.agent)", "Evidence source: \(i.source)",
                  "Session: \(i.session)", "Scope: \(i.scope)"]
        lines += i.examples.prefix(4).map { "Example: \($0)" }
        if let d = i.decisionID { lines.append("Event ID: \(d)") }
        return CopyText.clean([CopyText.header] + lines)
    }

    /// The brief for a protection-lowering request.
    static func policyBrief(summary: String, chain: String, team: String) -> String {
        ["What happened: \(PolicyWords.plain(summary))",
         "Requested by: \(PolicyWords.requester(chain))",
         "If you turn protection down: \(PolicyWords.loses(summary))",
         "Details: \(summary) (caller \(chain.isEmpty ? "unknown" : chain), signed \(team.isEmpty ? "unknown" : team))",
         "What you can do: keep protection (recommended), or turn it down in Kai"].joined(separator: "\n")
    }
}

/// 0.5.3 §1.1: the plain text every Copy button and ⌘C put on the clipboard.
/// Kai version, ISO time, agent, session, a project-relative path (or
/// one outside it says so), action, decision, reason, rule id, evidence label and
/// event id. Never a value, a command line, a prompt or file contents: the
/// same redaction the UI uses, and any line holding a redaction marker or a
/// canary is dropped.
enum CopyText {
    /// Set by the app at launch (the bundle's version); tests set their own.
    static var version: String = (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String) ?? "unknown"
    static var header: String { "Kai \(version)" }

    private static let isoF: ISO8601DateFormatter = { let f = ISO8601DateFormatter(); f.formatOptions = [.withInternetDateTime]; return f }()
    static func iso(_ ts: Double) -> String { isoF.string(from: Date(timeIntervalSince1970: ts)) }

    /// "src/app.ts" inside the project, else the real path; "outside project"
    /// only when the project is known.
    static func path(_ p: String, project: String?) -> String {
        guard let w = project, !w.isEmpty, w != "/" else { return PathWords.homeShort(p) }
        if p == w { return (w as NSString).lastPathComponent }
        if p.hasPrefix(w + "/") { return String(p.dropFirst(w.count + 1)) }
        return p.hasPrefix("/") || p.hasPrefix("~") ? PathWords.homeShort(p) + " (outside project)" : p
    }

    /// "Confirmed", "Reported" or "Incomplete" from a longer evidence text.
    static func label(_ evidence: String) -> String {
        let l = evidence.lowercased()
        if l.hasPrefix("confirmed") || l.hasPrefix("observed") { return "Confirmed" }
        if l.hasPrefix("reported") || l.hasPrefix("requested") || l.contains("hook") { return "Reported" }
        if l.hasPrefix("incomplete") || l.contains("unattributed") || l.isEmpty { return "Incomplete" }
        return "Confirmed"
    }

    static func clean(_ lines: [String]) -> String {
        lines.filter { !$0.contains("REDACTED") && !$0.contains("KAI_CANARY") }.joined(separator: "\n")
    }

    static func stop(_ e: AuditEvent, session: String?, project: String?) -> String {
        let ts = e.date.map { isoF.string(from: $0) } ?? e.ts
        var lines = [header, "Time: \(ts)", "Agent: \(e.agentName)", "Session: \(session ?? "unknown")"]
        let k = StopWords.kind(e)
        if k == .read || k == .change, let p = e.excerpt, !p.isEmpty {
            let full = p.hasPrefix("/") || p.hasPrefix("~") ? p : ((e.cwd ?? "") as NSString).appendingPathComponent(p)
            lines.append("Path: \(path(full, project: project ?? e.cwd))")
        } else if k == .connection, let site = e.blockedSite ?? e.target {
            lines.append("Site: \(site)")
        }
        lines.append("Action: \(e.actionLabel ?? "Request")")
        let decided = e.isBlock ? "Stopped" : e.decision == "ask" ? "Asked you" : e.verb
        lines.append("Decision: \(decided)")
        lines.append("Reason: \(StopReason.of(e)?.rawValue ?? "other rule")")
        let w = CardText.why(e.detail)
        if !w.isEmpty { lines.append("Why: \(w)") }
        if !e.rule.isEmpty { lines.append("Rule: \(e.rule)") }
        lines.append("Evidence: \(e.isUnattributed ? "Incomplete (unattributed: Kai couldn't tell which program this was)" : e.isStorage && (e.session ?? "").isEmpty ? "Incomplete (not tied to an agent session)" : "Confirmed (Kai's own decision)")")
        lines.append("Event ID: \(e.decision_id ?? e.id)")
        lines.append("What happened: \(StopWords.line(e))")
        return clean(lines)
    }

    /// A health, error or Repair message.
    static func message(_ title: String, detail: String = "", where place: String) -> String {
        clean([header, "Time: \(isoF.string(from: Date()))", "Where: \(place)", "Message: \(title)"]
              + (detail.isEmpty ? [] : ["Details: \(detail)"]))
    }

    /// Settings → Copy diagnostics.
    static func diagnostics(macOS: String, extensionVersion: String, policyVersion: String,
                            readiness: [(String, String)], agents: [(String, String)]) -> String {
        var lines = [header, "Time: \(isoF.string(from: Date()))", "macOS: \(macOS)",
                     "Extension: \(extensionVersion)", "Policy: \(policyVersion)", "", "Readiness:"]
        lines += readiness.map { "  \($0.0): \($0.1)" }
        lines += ["", "Agents:"]
        lines += agents.map { "  \($0.0): \($0.1)" }
        return clean(lines)
    }
}
