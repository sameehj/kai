// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
import Foundation

/// One record of ~/.kai/audit.log. The log never holds secret values: rule
/// names, short reasons and, for decisions, an excerpt of what was blocked
/// with every rule match already hidden by the scanner.
/// Identical incidents collapsed with a count, for the menu's Recent list.
struct EventGroup: Identifiable {
    let event: AuditEvent
    let count: Int
    var id: String { event.id }
}

struct AuditEvent: Decodable, Identifiable, Equatable {
    /// "Always protected" only while the Files wall is verified enforcing (its
    /// heartbeat says block); otherwise a hook stopped it, and Kai says so.
    /// Set by the app from kai_wall_observed_level("storage").
    static var filesEnforcing = false
    let ts: String
    let source: String
    let event: String
    let decision: String
    let rule: String
    /// As written in the log. Records before Nov 2 hold scanner ids
    /// ("secret:generic_secret_assign x1 (redact)"); show `detail`.
    let rawDetail: String
    /// What the record says, in plain words: never a rule id or the configured
    /// action ("(redact)" on a block misled). Recent, Activity and the copied
    /// brief all read this.
    var detail: String { PlainDetail.text(rawDetail, source: source, decision: decision, isPrompt: isPrompt) }
    let h: String
    // Context, on records written since Kai 0.1 "activity" (absent on older ones)
    let tool: String?
    let target: String?
    let match: String?
    let session: String?
    let cwd: String?

    var identity: String? = nil   // the agent's verified signing identity (network records)
    var decision_id: String? = nil   // Nov 1 step 4: the ID the agent was given with a denial
    /// preview.4: > 0 on a record that counts the same stop again.
    var repeats: Int? = nil
    /// preview.4: an agent's background process was stopped; nobody was waiting.
    var background: Bool? = nil
    /// How many tries this record stands for.
    var tries: Int { max(repeats ?? 1, 1) }
    /// Worth a card or a notification: a new stop someone is waiting on.
    var interrupts: Bool { isBlock && !isSilent && !isKaiSelfBlock && background != true && (repeats ?? 0) == 0 }
    /// "Codex tried to change its own configuration. Kai stopped it.": the
    /// extension's own sentence (preview.4), else nil.
    var stopSentence: String? {
        guard isStorage, let r = rawDetail.range(of: " Kai stopped it."), rawDetail.contains(" tried to ") else { return nil }
        return String(rawDetail[..<r.upperBound])
    }

    enum CodingKeys: String, CodingKey {
        case ts, source, event, decision, rule, rawDetail = "detail", h, tool, target, match, session, cwd,
             identity, decision_id, repeats, background
    }
    var id: String { h }
    var date: Date? { AuditEvent.iso.date(from: ts) }
    var isBlock: Bool { decision == "block" }
    /// preview.2: Kai stopping Kai (the signed kai CLI and its session
    /// records, kai-mask reading the pause markers; Dec 22-23). Not a stop of
    /// an agent: never in Recent or today's count (kai_audit_is_self_block).
    var isKaiSelfBlock: Bool {
        guard isStorage, isBlock else { return false }
        let t = target ?? ""
        if t.hasPrefix("kai-component:") {
            return rawDetail.contains("changing a file your rules protect") || rawDetail.contains("Kai's session")
        }
        return t.contains("/.kai/registry/pause-") && rawDetail == "agent open of a protected file"
    }
    /// "After the block, the agent ..." follow-ups belong to their block.
    var isNote: Bool { decision == "note" }
    var isExempt: Bool { decision == "exempt" }
    var isNotable: Bool { decision != "allow" }
    var isNetwork: Bool { source == "network" || source == "gateway" }
    var isStorage: Bool { source == "storage" }
    /// 2.0: a storage record about a process Kai couldn't attribute
    /// (Indeterminate): never called an agent.
    var isUnattributed: Bool {
        isStorage && (event.lowercased().hasPrefix("unattributed") || rule == "unattributed_process")
    }
    /// 2.0: a storage record's category word, from its fingerprint
    /// ("git-host:3f2a…" in match or target) or a bare-word rule. nil when none.
    var storageCategory: String? {
        guard isStorage else { return nil }
        func word(_ s: String?) -> String? {
            guard let s, let i = s.firstIndex(of: ":"), !s.contains("/") else { return nil }
            let w = s[..<i].lowercased()
            return !w.isEmpty && w.count <= 40 && w.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" }) ? w : nil
        }
        if let w = word(match) ?? word(target) { return w }
        let r = rule.lowercased()
        let codes: Set<String> = ["protected_resource", "unattributed_process", ""]
        return !codes.contains(r) && !r.contains("/") && !r.contains(" ") && r.allSatisfy({ $0.isLetter || $0 == "-" }) ? r : nil
    }
    /// 2.0.1: one cause, one row: the same agent doing the same thing to the
    /// same kind of file (300 plugin files, one update), whatever the names.
    var causeKey: String {
        let folder = ((target ?? "") as NSString).deletingLastPathComponent
        return [agentName, session ?? "", storageCategory ?? "\(match ?? rule)|\(folder)", tool ?? "", decision].joined(separator: "|")
    }
    var isPrompt: Bool { event == "UserPromptSubmit" || event == "beforeSubmitPrompt" }

    /// Network, gateway and storage records name the agent in `event`; hook
    /// records put it in `source`.
    var agentName: String {
        let who = (isNetwork || isStorage) ? event : source
        if isStorage {
            // 2.0: the extension names the subject: an agent, "<process> (verified
            // non-agent)" or "unattributed process (<process>)".
            if isUnattributed { return "An unattributed process" }
            if who.contains(" ") || who.contains("(") { return who.prefix(1).uppercased() + who.dropFirst() }
        }
        switch who {
        case "claude": return "Claude Code"
        case "cursor", "grok": return "Grok Build"
        case "codex": return "Codex"
        case "anthropic", "openai", "openrouter": return "AI gateway (\(who))"
        default: return who.capitalized
        }
    }

    /// What kind of action it was, in words.
    var actionLabel: String? {
        if isPrompt { return "Prompt" }
        if isNetwork { return "Connection" }
        if isStorage { return "File access" }
        switch tool ?? "" {
        case "Bash", "Shell", "shell": return "Command"
        case "Read": return "File read"
        case "Edit", "MultiEdit", "Write", "NotebookEdit", "apply_patch": return "File edit"
        case "Grep", "Glob", "LS": return "File search"
        case "": return nil
        case let t where t.hasPrefix("mcp__") || t == "MCP": return "Tool call"
        case let t: return t
        }
    }

    var verb: String {
        if source == "grant" {
            switch event {
            case "approved", "used": return "Allowed"
            case "revoked", "expired": return "Ended"
            case "denied": return "Kept blocked"
            case "dismissed", "unanswered": return "Not answered"
            default: break
            }
        }
        switch decision {
        case "block": return (isNetwork || isStorage) ? "Blocked" : "Denied by agent check"
        case "log": return isNetwork ? "Observed" : "Noticed"
        case "note": return "Note"
        case "allow": return "Allowed"
        case "exempt": return "Allowed by your exception"
        case "ask": return "Asked you"
        case "redact", "replace": return "Cleaned"
        default: return "Warning"
        }
    }

    // MARK: batch 2: silent records, grant records, plain sentences

    /// Telemetry, a remembered "Keep blocked", and the QUIC fallback: in the
    /// log and in Activity, never in Recent, notifications or counts.
    var isTelemetry: Bool { detail.hasPrefix("telemetry to ") }
    var isKeptBlocked: Bool { detail.hasPrefix("kept blocked") }
    var isQUICFallback: Bool { isNetwork && target == "QUIC" }
    var isSilent: Bool { isTelemetry || isKeptBlocked || isQUICFallback }
    var isGrant: Bool { source == "grant" }
    /// A network decision made without a site name (bare address, no SNI).
    var isUnknownHost: Bool { isNetwork && detail.hasSuffix("host unknown") }
    /// The agent's key ("claude"): network/storage records name it in `event`,
    /// grant records in their detail ("agent=claude").
    var agentKey: String {
        if isGrant, let r = detail.range(of: "agent=") {
            return String(detail[r.upperBound...].prefix { !$0.isWhitespace })
        }
        return (isNetwork || isStorage) ? event : source
    }

    private static func title(_ key: String) -> String {
        switch key {
        case "claude": return "Claude Code"
        case "codex": return "Codex"
        case "cursor", "grok": return "Grok Build"
        case "": return "An agent"
        default: return key.prefix(1).uppercased() + key.dropFirst()
        }
    }

    /// One plain sentence, no internal ids and no cut-off reasons, e.g.
    /// "Claude Code tried an unknown site (1.1.1.1). Blocked."
    var plainSentence: String {
        let who = isGrant ? AuditEvent.title(agentKey) : agentName
        let outcome = isBlock ? "Blocked." : decision == "log" ? "Observed, not blocked." : ""
        let t = target ?? ""
        if isGrant {
            switch event {
            case "approved": return "You allowed \(who) to use \(t)."
            case "used": return "\(who) used its permission for \(t)."
            case "denied": return "You kept \(t) blocked for \(who)."
            case "dismissed": return "The card for \(t) was closed. It's always protected, so it stays blocked."
            case "unanswered": return "Nobody answered the card for \(t). It stays blocked."
            case "revoked": return "The permission for \(t) was removed."
            case "expired": return "The permission for \(t) ended."
            case "rejected": return "Kai ignored a permission for \(t) that wasn't signed by Kai."
            case "requested": return "\(who) asked to use \(t)."
            default: return "\(who): permission \(event) for \(t)."
            }
        }
        if isNetwork {
            if isQUICFallback { return "\(who) tried QUIC; Kai made it use HTTPS so it can see the site." }
            if isTelemetry { return "\(who) telemetry was blocked (not asked about)." }
            if isKeptBlocked { return "\(who) tried \(t) again. Kept blocked, as you chose." }
            if isUnknownHost {
                let addr = t.hasPrefix("[") ? String(t.prefix { $0 != "]" }) + "]"
                                            : String(t.split(separator: ":").first ?? Substring(t))
                let kind = detail.hasPrefix("Port ") ? "a connection on port \(detail.dropFirst(5).prefix { $0 != " " })"
                         : (detail.hasPrefix("an encrypted") || detail.hasPrefix("QUIC") || detail.hasPrefix("TLS"))
                           ? "an encrypted connection without a site name" : "an unknown site"
                return "\(who) tried \(kind) (\(addr)). \(outcome)"
            }
            return "\(who) tried to reach \(t). \(outcome)"
        }
        if let s = stopSentence { return s }
        if isStorage && rule == "own-plugins" { return detail }   // 2.0.1: "Codex updated its plugins."
        if isStorage {
            // A fingerprint ("ssh-key:3f2a…") is never shown as a file name.
            let name = storageCategory != nil ? "" : (t as NSString).lastPathComponent
            return "\(who) tried to open \(name.isEmpty ? "a protected file" : name). \(outcome)"
        }
        if decision == "redact" || decision == "replace" {
            return "Kai removed a secret from \(who)'s \(isPrompt ? "prompt" : "request")."
        }
        // Spec §4/§8: an agent check, in words; the rule stays behind Why?.
        if isBlock && isBuiltinRule {
            // "change" unless it was a read: a shell `sed -i` or `mv` on a
            // settings file changes it, whatever the tool is called.
            let reads = ["Read", "Grep", "Glob", "NotebookRead"].contains(tool ?? "")
                || detail.hasPrefix("Kai stopped reading") || isPlainShellRead
            return "\(who) tried to \(reads ? "read" : "change") Kai's settings. "
                + (AuditEvent.filesEnforcing ? "Always protected." : "Stopped.")
        }
        if isBlock && detail.hasPrefix("Kai blocked ") {
            let rest = detail.dropFirst("Kai blocked ".count)
            let what = (rest.split(separator: ":", maxSplits: 1).first.map(String.init) ?? String(rest))
                .replacingOccurrences(of: "`", with: "")
            return "\(who) tried \(what). Blocked."
        }
        if isBlock && detail.contains("protected path") {
            return "\(who) tried to open \(rule.isEmpty ? "a protected file" : rule). Blocked."
        }
        return summary
    }

    /// One readable line, e.g. "Claude Code · denied by agent check: Kai stopped reading ~/.ssh".
    var summary: String {
        let what = detail.isEmpty ? (rule.isEmpty ? event : rule) : detail
        return "\(agentName) · \(verb.prefix(1).lowercased() + verb.dropFirst()): \(what)"
    }

    /// The record's excerpt, if Kai kept one.
    var excerpt: String? { (target?.isEmpty ?? true) ? nil : target }

    // MARK: "Not a threat"

    /// Kai's own protection (its files, the agents' hook settings): never
    /// exempted. Mirrors kai_rule_is_builtin in src/scan.c.
    var isBuiltinRule: Bool {
        let builtin = ["kai_self_protect", "~/.kai", ".claude/settings.json", ".claude/settings.local.json",
                       ".cursor/hooks.json", ".codex/hooks.json", ".codex/config.toml",
                       "NativeMessagingHosts/io.github.sameehj.kai.json", "hooks.json", "config.toml"]
        return builtin.contains { rule == $0 || rule.hasSuffix($0) }
    }

    private var isShell: Bool { ["Bash", "Shell", "shell"].contains(tool ?? "") }
    /// A single shell command that only reads (`cat f`, `head f`): no
    /// redirect, pipe, chain or in-place flag. Anything else counts as a change.
    private var isPlainShellRead: Bool {
        guard isShell, let cmd = excerpt?.trimmingCharacters(in: .whitespaces), !cmd.isEmpty else { return false }
        if cmd.contains(where: { ">|;&`$".contains($0) }) || cmd.contains(" -i") { return false }
        let first = String(cmd.prefix { !$0.isWhitespace })
        return ["cat", "head", "tail", "less", "more", "grep", "rg", "ls", "stat", "wc", "file", "diff", "jq"].contains(first)
    }
    private var isFileTool: Bool {
        ["Read", "Edit", "MultiEdit", "Write", "NotebookEdit", "Grep", "Glob", "LS"].contains(tool ?? "")
    }

    /// An exception for this exact command is possible: a shell command
    /// blocked by an upload or protected-path rule.
    var canExemptCommand: Bool {
        (isBlock || decision == "warn" || decision == "ask") && isShell && excerpt != nil && !rule.isEmpty && !isBuiltinRule
    }

    /// Driving a terminal app runs anything outside Kai's checks: its exact-command
    /// allow lasts 15 minutes and needs owner authentication.
    var exemptIsTimed: Bool { rule == "terminal_control" }
    var exemptLabel: String { exemptIsTimed ? "Allow this exact command for 15 minutes (Touch ID)" : "Allow this exact command" }

    /// The glob `kai policy add exempt` gets: the command as recorded, with
    /// hidden parts and cut-off ends as wildcards, so it matches the real
    /// command and little else.
    var exemptPattern: String? {
        guard var t = excerpt else { return nil }
        var head = "", tail = ""
        if t.hasPrefix("…") { t.removeFirst(); head = "*" }
        if t.hasSuffix("…") { t.removeLast(); tail = "*" }
        let ns = t as NSString
        var out = "", last = 0
        for m in AuditEvent.redacted.matches(in: t, range: NSRange(location: 0, length: ns.length)) {
            out += AuditEvent.globEscape(ns.substring(with: NSRange(location: last, length: m.range.location - last))) + "*"
            last = m.range.location + m.range.length
        }
        return head + out + AuditEvent.globEscape(ns.substring(from: last)) + tail
    }

    /// The file a file-tool block was about, as a policy path (absolute,
    /// ~ for home), for an "allow" exception. nil when that isn't possible.
    var allowablePath: String? {
        guard isBlock || decision == "ask", isFileTool, !isBuiltinRule, var p = excerpt,
              !p.contains("REDACTED") else { return nil }
        if !p.hasPrefix("/") && !p.hasPrefix("~") {
            guard let cwd, !cwd.isEmpty else { return nil }
            p = (cwd as NSString).appendingPathComponent(p)
        }
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        if p.hasPrefix(home + "/") { p = "~" + p.dropFirst(home.count) }
        return p.contains(" ") || p.contains("#") ? nil : p
    }

    /// What the scanner put where a secret was: a wildcard in an exception.
    private static let redacted = try! NSRegularExpression(pattern: #"\[REDACTED by Kai: [^\]]*\]"#)

    /// Literal text for fnmatch. A policy line can't hold '#' or a line
    /// break, so those become '?' (any one character).
    private static func globEscape(_ s: String) -> String {
        var r = ""
        for c in s {
            switch c {
            case "*", "?", "[", "\\": r += "\\\(c)"
            case "\n", "\r", "#": r += "?"
            default: r.append(c)
            }
        }
        return r
    }

    private static let iso: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        return f
    }()
}

/// Follows the audit log by polling its size. New notable records are handed
/// to `onNew`; the first read only fills history, so old events never notify.
final class AuditTail {
    private let url: URL
    private var offset: UInt64 = 0
    private var partial = Data()
    private(set) var recent: [AuditEvent] = []
    private let keep = 300

    init(path: String) { url = URL(fileURLWithPath: path) }

    /// Returns the notable events that appeared since the last call.
    func poll() -> [AuditEvent] {
        guard let fh = try? FileHandle(forReadingFrom: url) else {
            offset = 0
            return []
        }
        defer { try? fh.close() }
        let size = (try? fh.seekToEnd()) ?? 0
        if size < offset { offset = 0; partial = Data(); recent = [] } // rotated or truncated
        if size == offset { return [] }

        let firstRead = offset == 0
        // On the first read only look at the tail; the log can be large.
        let start = firstRead && size > 512_000 ? size - 512_000 : offset
        try? fh.seek(toOffset: start)
        var data = partial + ((try? fh.readToEnd()) ?? Data())
        offset = size

        // Keep an incomplete last line for next time.
        if let lastNL = data.lastIndex(of: UInt8(ascii: "\n")) {
            partial = data[(lastNL + 1)...]
            data = data[..<lastNL]
        } else {
            partial = data
            return []
        }

        let decoder = JSONDecoder()
        var fresh: [AuditEvent] = []
        for line in data.split(separator: UInt8(ascii: "\n")) {
            if let e = try? decoder.decode(AuditEvent.self, from: line), e.isNotable {
                fresh.append(e)
            }
        }
        recent = Array((fresh.reversed() + recent).prefix(keep))
        return firstRead ? [] : fresh
    }
}

/// Nov 2: scanner findings in plain words, for records written before the CLI
/// said them that way. Mirrors kai_rule_plain in src/scan.c.
enum PlainDetail {
    private static let words: [String: String] = [
        "private_key_block": "a private key", "aws_access_key": "an AWS access key",
        "aws_secret_key": "an AWS secret key", "github_token": "a GitHub token", "gitlab_token": "a GitLab token",
        "slack_token": "a Slack token", "stripe_key": "a Stripe key", "google_api_key": "a Google API key",
        "openai_key": "an OpenAI API key", "anthropic_key": "an Anthropic API key",
        "openrouter_key": "an OpenRouter API key", "jwt": "a login token (JWT)",
        "db_url_with_password": "a database address with its password", "password_assign": "a password",
        "generic_secret_assign": "a password-like secret",
    ]
    // Split so Kai's own tree scan doesn't read the pattern as an assignment.
    private static let finding = "(?:secret" + #":([A-Za-z0-9_.\-]+)|term:([^,]+?)|([A-Za-z0-9_.\-]+)) x[0-9]+ \((?:redact|block|warn|replace|none)\)"#
    private static let run = try! NSRegularExpression(pattern: "\(finding)(?:, \(finding))*")
    private static let one = try! NSRegularExpression(pattern: finding)

    private static func word(_ m: NSTextCheckingResult, in s: NSString) -> String {
        func g(_ i: Int) -> String? { m.range(at: i).location == NSNotFound ? nil : s.substring(with: m.range(at: i)) }
        if let t = g(2) { return "the company term \"\(t)\"" }
        let id = g(1) ?? g(3) ?? ""
        return words[id] ?? "a secret your rule \"\(id)\" looks for"
    }

    private static func joined(_ w: [String]) -> String {
        var u: [String] = []
        for x in w where !u.contains(x) { u.append(x) }
        return u.count < 2 ? (u.first ?? "") : u.dropLast().joined(separator: ", ") + " and " + u.last!
    }

    /// The findings in one run ("secret:a x1 (redact), secret:b x2 (block)") as words.
    private static func findings(_ run: String) -> String {
        let ns = run as NSString
        return joined(one.matches(in: run, range: NSRange(location: 0, length: ns.length)).map { word($0, in: ns) })
    }

    static func text(_ raw: String, source: String, decision: String, isPrompt: Bool) -> String {
        guard raw.contains(" x"), raw.contains("(") else { return raw }
        let ns = raw as NSString
        let runs = run.matches(in: raw, range: NSRange(location: 0, length: ns.length))
        guard !runs.isEmpty else { return raw }
        if isPrompt && decision == "block", runs.count == 1, runs[0].range.length == ns.length {
            let agent = ["claude": "Claude Code", "codex": "Codex", "cursor": "Grok Build"][source] ?? "This agent"
            return "Prompt blocked: it contained \(findings(raw)). \(agent) can't redact prompts, so Kai blocked it."
        }
        var out = raw
        for m in runs.reversed() {
            let r = Range(m.range, in: out)!
            out.replaceSubrange(r, with: findings(String(out[r])))
        }
        return out
    }
}

/// C4: `kai why <decision-id> --json`, one decision record re-checked against
/// the current rules. Every field is optional: an older CLI without `why`
/// (or a failed run) gives nil, and the sheet hides these lines.
struct WhyRecord: Decodable, Equatable {
    var id: String? = nil
    var ts: String? = nil
    var agent: String? = nil
    var component: String? = nil     // "agent hook" | "network wall" | "storage wall"
    var rule: String? = nil
    var target: String? = nil
    var session: String? = nil
    var attribution: String? = nil   // "hook: Claude Code session ab12" | "Unattributed"
    var recovery: String? = nil
    var reason: String? = nil
    var retry: String? = nil         // "stopped (rule …)" | "allowed" | "not re-checkable: …"

    static func parse(_ json: String) -> WhyRecord? {
        guard let d = json.data(using: .utf8), let r = try? JSONDecoder().decode(WhyRecord.self, from: d) else { return nil }
        return r
    }
    /// "Retry would now be: allowed", or nil when the CLI didn't say.
    var retryLine: String? {
        guard let r = retry?.trimmingCharacters(in: .whitespacesAndNewlines), !r.isEmpty else { return nil }
        return "Retry would now be: \(r)"
    }
    /// Kai couldn't tie the stop to an agent session.
    var isUnattributed: Bool { attribution?.lowercased().hasPrefix("unattributed") ?? false }
}
