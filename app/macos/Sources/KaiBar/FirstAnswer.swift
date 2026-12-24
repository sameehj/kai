// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// 0.5.3 §1.4: "Ask about this" answers at once. The new thread opens with the
// question "What is this, and why did it happen?" and Kai's answer, built
// only from Kai's records (no model, no network): what happened, why, what
// Kai did, what you can do, and the evidence label. A local model may later
// reword it; without one this is the answer. Never a secret value, a command
// line, a prompt or file contents. Foundation only (tests/app/first_main.swift).
import Foundation

/// What an "Ask about this" thread is about, from Kai's records.
struct AskSubject: Equatable {
    enum Kind: Equatable { case stop, connection, activity, error, session }
    var kind: Kind
    var title: String
    var agent: String = ""
    var action: String = ""
    var time: Date? = nil
    var session: String = ""
    /// Why, in plain words (the rule's meaning, never its match).
    var why: String = ""
    var did: String = ""
    /// The narrow allow Kai offers here, in words ("Allow this exact command"); nil when none.
    var allow: String? = nil
    var privateKey: Bool = false
    /// "Confirmed", "Reported" or "Incomplete", with its reason.
    var evidence: String = ""
    var ruleID: String = ""
    /// 2.0: for a storage stop on a credential group, which tools may still
    /// use it ("`gh` may use your GitHub login; ..."); "" when none.
    var toolUse: String = ""
}

enum FirstAnswer {
    static let question = "What is this, and why did it happen?"

    private static let clock: DateFormatter = { let f = DateFormatter(); f.dateFormat = "MMM d, HH:mm"; return f }()

    /// The first answer, as Kai's own text.
    static func text(_ s: AskSubject) -> String {
        var happened = s.title
        var parts: [String] = []
        if !s.agent.isEmpty { parts.append(s.agent) }
        if !s.action.isEmpty { parts.append(s.action.lowercased()) }
        if let t = s.time { parts.append(clock.string(from: t)) }
        if !s.session.isEmpty { parts.append("session " + s.session) }
        if !parts.isEmpty { happened += " (" + parts.joined(separator: ", ") + ")" }
        var lines = ["What happened: " + happened + "."]
        lines.append("Why: " + (s.why.isEmpty ? whyDefault(s) : s.why))
        lines.append("What Kai did: " + (s.did.isEmpty ? didDefault(s) : s.did))
        if !s.toolUse.isEmpty { lines.append("Who may use it: " + s.toolUse) }
        lines.append("What you can do: " + todo(s))
        lines.append("Evidence: " + (s.evidence.isEmpty ? "Incomplete (Kai has no record that says more)" : s.evidence))
        return lines.filter { !$0.contains("REDACTED") && !$0.contains("KAI_CANARY") }.joined(separator: "\n")
    }

    /// The follow-up chips: "How do I allow it?" only where an allow exists.
    static func chips(_ s: AskSubject) -> [String] {
        var c = ["Is this safe?"]
        if s.allow != nil || s.privateKey { c.append("How do I allow it?") }
        c.append("Show related activity")
        return c
    }

    private static func whyDefault(_ s: AskSubject) -> String {
        switch s.kind {
        case .stop: return "one of Kai's rules matched this request."
        case .connection: return "Kai records the connections agents make while Internet watching is on."
        case .activity: return "the agent's hook reported this request to Kai before the tool ran."
        case .error: return "Kai found this problem when it last checked."
        case .session: return "this is an agent session Kai sees on this Mac."
        }
    }

    private static func didDefault(_ s: AskSubject) -> String {
        switch s.kind {
        case .stop: return "stopped it. The agent was told why; nothing ran."
        case .connection: return "recorded it. Nothing was blocked."
        case .activity: return "recorded it. It wasn't stopped."
        case .error: return "recorded the problem. Until it's fixed, what it covers may not be checked."
        case .session: return "records what this session's hooks report."
        }
    }

    private static func todo(_ s: AskSubject) -> String {
        var opts: [String] = []
        if s.privateKey { opts.append("if you meant it, allow it once with Touch ID (break-glass for private keys)") }
        if let a = s.allow { opts.append(a.prefix(1).lowercased() + a.dropFirst() + " (from the record)") }
        switch s.kind {
        case .stop:
            opts.append("press Not right if Kai was wrong")
        case .error:
            opts.append("use Repair in Kai, or copy the message for support")
        default:
            break
        }
        if opts.isEmpty { return "nothing needed." }
        return opts.joined(separator: "; ") + "."
    }
}

extension AskSubject {
    /// A stop or connection from its audit record.
    static func of(_ e: AuditEvent, session: String = "") -> AskSubject {
        let reason = StopReason.of(e)
        let isStop = e.isBlock
        var s = AskSubject(kind: e.isNetwork && !isStop ? .connection : isStop ? .stop : .activity,
                           title: isStop ? StopWords.line(e) : e.plainSentence)
        s.agent = e.agentName
        s.action = e.actionLabel ?? ""
        s.time = e.date
        s.session = session
        s.ruleID = e.rule
        if isStop {
            let w = CardText.why(e.detail)
            let category = reason.map { "it " + ($0 == .blockedSite ? "went to a site on your block list"
                                                  : $0 == .tokenPrint ? "was " + $0.phrase(content: false)
                                                  : StopReason.isContent(e) ? $0.phrase(content: true) : "touched your " + $0.rawValue) }
            s.why = [category, w.isEmpty ? nil : "Kai's rule: " + w].compactMap { $0 }.joined(separator: ". ") + "."
            if let cw = CardText.componentWhy(e.detail) { s.why = cw }   // preview.2: kind of file and why
            if e.isStorage && reason == .tokenPrint, let t = StopWords.tokenPrintSentence(e.detail) {
                s.why = t
            }
            s.did = e.isNetwork ? "refused the connection."
                : e.isStorage && reason == .tokenPrint
                    ? "refused to run the command. macOS ends a refused command at once, so the terminal shows \"Killed: 9\" (exit code 137). The command never ran and nothing was printed."
                : e.isStorage ? "refused it before the file was opened."
                : "stopped it before it ran. The agent was told why."
        }
        s.privateKey = isStop && reason == .privateKey
        if isStop && !s.privateKey {
            if e.canExemptCommand { s.allow = e.exemptLabel }
            else if e.allowablePath != nil { s.allow = "Allow this file for this agent" }
        }
        if isStop && e.isStorage, let w = e.storageCategory, let g = StorageGroups.group(forWord: w) {
            s.toolUse = StorageGroups.toolUseLine(group: g) ?? ""
        }
        s.evidence = e.isUnattributed
            ? "Incomplete (unattributed: Kai couldn't tell which program this was, so it stopped it)"
            : e.isStorage && (e.session ?? "").isEmpty
            ? "Incomplete (Kai couldn't tie it to an agent session)"
            : e.isNetwork ? "Confirmed (Kai's network extension saw it)" : "Confirmed (Kai's own decision)"
        return s
    }

    /// An Activity record (the event Kai's records hold; a stop when it has one).
    static func of(_ i: ActivityItem, event: AuditEvent? = nil) -> AskSubject {
        if let e = event { var s = of(e, session: i.session); s.title = i.title.isEmpty ? s.title : i.title; return s }
        var s = AskSubject(kind: i.kind == .stop ? .stop : i.kind == .connection ? .connection : .activity, title: i.title)
        s.agent = i.agent
        s.session = i.session
        s.action = i.kind.rawValue
        s.why = i.explanation
        s.evidence = i.kind == .connection ? "Confirmed (Kai's network extension saw it)"
            : i.kind == .stop ? "Confirmed (Kai's own decision)" : "Reported (the agent's hook said so)"
        return s
    }

    /// A live session from its Now card.
    static func session(_ f: SessionFocus) -> AskSubject {
        var s = AskSubject(kind: .session, title: "\(f.agentTitle) session in \(f.project)")
        s.agent = f.agentTitle
        s.session = [f.project, f.tab].filter { !$0.isEmpty && $0 != "—" }.joined(separator: " · ")
        let counts = f.counts.filter { $0.notReportedBy == nil && ($0.value ?? 0) > 0 }.map(\.text)
        s.why = "\(f.state), \(f.started)." + (f.last.map { " Last: \($0)." } ?? "")
            + (counts.isEmpty ? "" : " Recorded: " + counts.joined(separator: ", ") + ".")
        s.did = f.stops == 0 ? "recorded what its hooks reported; nothing was stopped."
            : "stopped \(f.stops == 1 ? "1 request" : "\(f.stops) requests")" + (f.stopLine.map { "; most recently: \($0)" } ?? "") + "."
        s.evidence = f.recording ? "Reported (the agent's hooks)" : "Incomplete (recording is off: Kai keeps only stops)"
        return s
    }

    /// A health, error or Repair message.
    static func error(_ title: String, detail: String) -> AskSubject {
        var s = AskSubject(kind: .error, title: title)
        s.why = detail.isEmpty ? "" : detail
        s.evidence = "Confirmed (Kai's own check)"
        return s
    }
}
