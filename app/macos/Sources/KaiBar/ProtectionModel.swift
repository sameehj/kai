// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// preview.3: what the mini window and Now say first, from what is really
// running (the walls' measured heartbeats and macOS's answer about each
// extension), never from a setting:
//
//   Protecting your secrets
//   Files: On · Internet: Recording
//   Today: 14 values hidden · 2 stopped
//   Claude Code · Codex · Cursor
//
// Also the stop card's words and rules (one sentence; no card when it can't
// be allowed or the agent already has another way; repeats as one row).
// Foundation only: compiled into the app tests (tests/app/preview3_main.swift).
import Foundation

enum KaiWordsMain {
    /// The one headline, wherever the app has one. Never claim more:
    /// Internet is recorded, not blocked.
    static let headline = "Kai keeps your keys and passwords away from your AI agents."
}

/// Where a row's one Fix button goes.
enum FixTarget: String, Equatable {
    case approveExtension    // System Settings → Login Items & Extensions
    case fullDiskAccess      // System Settings → Full Disk Access
    case setup               // Kai's Setup checklist
    case agents              // Settings → Agents
    case protection          // Settings → Protection
}

/// One wall, as measured: macOS's answer about the extension, then the
/// heartbeat level the running extension reports (2 block, 1 log, 0 off,
/// -1 not verified).
enum WallReading: Equatable {
    case notIncluded
    case starting
    case off
    case needsApproval
    case needsFullDiskAccess
    case allowFilter
    case failed
    /// preview.5: the running extension isn't the one this Kai carries.
    case updating
    case restartToUpdate
    case oldBuild
    /// The safety valve: secrets are still blocked, some other checks only record.
    case limited
    case running(level: Int)

    /// An old build is (or may still be) what runs.
    var outdated: Bool { self == .updating || self == .restartToUpdate || self == .oldBuild }
}

struct AgentReading: Equatable {
    var name: String
    var title: String
    var connected: Bool
    /// Its hooks failed a test, or it needs one step (Codex /hooks).
    var problem: String? = nil
    /// The user turned it off in Kai: not a problem, just not listed.
    var turnedOff = false
}

struct ProtectionInputs: Equatable {
    var files: WallReading
    var internet: WallReading
    var agents: [AgentReading]
    var valuesHidden: Int = 0
    var stopped: Int = 0
    var paused = false
    /// Kai itself can't run (its program is missing, its policy has an error).
    var kaiProblem: String? = nil
    /// Files is limited: why, and until when (StorageReadiness.limitedText).
    var limitedText: String? = nil
}

struct StatusRow: Equatable, Identifiable {
    let id: String
    let label: String
    let value: String
    let attention: Bool
    let fix: FixTarget?
    var line: String { "\(label): \(value)" }
}

struct ProtectionSummary: Equatable {
    let title: String
    /// "Protected" or "Needs attention" (replaces "Connected · hooks OK").
    let health: String
    let needsAttention: Bool
    /// Files and Internet, then Agents only when one needs something.
    let rows: [StatusRow]
    let todayLine: String
    let agentsLine: String
    var wallsLine: String { rows.filter { $0.id != "agents" }.map(\.line).joined(separator: " · ") }

    static let protectedWord = "Protected"
    static let attentionWord = "Needs attention"

    static func make(_ i: ProtectionInputs) -> ProtectionSummary {
        var rows = [filesRow(i.files, limited: i.limitedText), internetRow(i.internet)]
        if let a = agentsRow(i.agents) { rows.append(a) }
        let attention = i.paused || i.kaiProblem != nil || rows.contains(where: \.attention)
        let anyProtection: Bool = {
            if case .running(let l) = i.files, l >= 1 { return true }
            if i.files == .limited { return true }
            return i.agents.contains(where: \.connected)
        }()
        let title: String
        if i.kaiProblem != nil { title = "Kai is off" }
        else if i.paused { title = "Kai is paused" }
        else if i.files == .needsApproval { title = "Kai needs your approval" }
        else if i.files == .restartToUpdate || i.internet == .restartToUpdate { title = "Kai needs a restart" }
        else if i.files == .updating || i.internet == .updating { title = "Kai is updating" }
        else if i.files.outdated || i.internet.outdated { title = "Kai's update isn't finished" }
        else if !anyProtection { title = "Not protecting yet" }
        else { title = "Protecting your secrets" }
        return ProtectionSummary(title: title, health: attention ? attentionWord : protectedWord, needsAttention: attention,
                                 rows: rows, todayLine: today(valuesHidden: i.valuesHidden, stopped: i.stopped),
                                 agentsLine: agentsLine(i.agents))
    }

    static func filesRow(_ w: WallReading, limited: String? = nil) -> StatusRow {
        func r(_ v: String, _ fix: FixTarget?, attention: Bool = true) -> StatusRow {
            StatusRow(id: "files", label: "Files", value: v, attention: attention, fix: fix)
        }
        if let u = updateRow(w, id: "files", label: "Files") { return u }
        switch w {
        case .limited: return r(limited ?? "Kai limited itself. Your secrets are still blocked.", nil)
        case .running(let l) where l >= 2: return r("On", nil, attention: false)
        case .running(let l) where l == 1: return r("Watching only", .protection)
        case .running: return r("Off", .setup)                 // heartbeat says off, or none: not running
        case .starting: return r("Starting…", nil, attention: false)
        case .off: return r("Off", .setup)
        case .needsApproval, .allowFilter: return r("Needs approval", .approveExtension)
        case .needsFullDiskAccess: return r("Needs Full Disk Access", .fullDiskAccess)
        case .failed: return r("Not running", .setup)
        case .notIncluded: return r("Not in this version", nil, attention: false)
        case .updating, .restartToUpdate, .oldBuild: return r("Old version running", nil)   // updateRow has them
        }
    }

    /// The same words for both extensions while an old build is running.
    static func updateRow(_ w: WallReading, id: String, label: String) -> StatusRow? {
        let v: String
        switch w {
        case .updating: v = "Updating"
        case .restartToUpdate: v = "Restart your Mac to finish updating"
        case .oldBuild: v = "Old version running. Kai updates it when it next opens."
        default: return nil
        }
        return StatusRow(id: id, label: label, value: v, attention: true, fix: nil)
    }

    /// Internet is recorded, never "Protected".
    static func internetRow(_ w: WallReading) -> StatusRow {
        func r(_ v: String, _ fix: FixTarget?, attention: Bool = true) -> StatusRow {
            StatusRow(id: "internet", label: "Internet", value: v, attention: attention, fix: fix)
        }
        if let u = updateRow(w, id: "internet", label: "Internet") { return u }
        switch w {
        case .limited: return r("Recording", nil, attention: false)   // Files only
        case .updating, .restartToUpdate, .oldBuild: return r("Old version running", nil)
        case .running(let l) where l >= 1: return r("Recording", nil, attention: false)
        case .running(let l) where l == 0: return r("Off", .setup)
        case .running: return r("Not confirmed", .setup)       // no verified heartbeat yet
        case .starting: return r("Starting…", nil, attention: false)
        case .off: return r("Off", .setup)
        case .needsApproval: return r("Needs approval", .approveExtension)
        case .allowFilter: return r("Needs your OK", .setup)
        case .needsFullDiskAccess: return r("Needs approval", .approveExtension)
        case .failed: return r("Not running", .setup)
        case .notIncluded: return r("Not in this version", nil, attention: false)
        }
    }

    /// An "Agents" row only when an agent Kai found needs something.
    static func agentsRow(_ agents: [AgentReading]) -> StatusRow? {
        if let p = agents.first(where: { !$0.turnedOff && $0.problem != nil }) {
            return StatusRow(id: "agents", label: "Agents", value: p.problem!, attention: true, fix: .agents)
        }
        if let m = agents.first(where: { !$0.turnedOff && !$0.connected }) {
            return StatusRow(id: "agents", label: "Agents", value: "\(m.title) isn't connected", attention: true, fix: .agents)
        }
        return nil
    }

    /// "Today: 14 values hidden · 2 stopped".
    static func today(valuesHidden: Int, stopped: Int) -> String {
        "Today: \(valuesHidden) value\(valuesHidden == 1 ? "" : "s") hidden · \(stopped) stopped"
    }

    /// The agents Kai found and protects: "Claude Code · Codex · Cursor".
    static func agentsLine(_ agents: [AgentReading]) -> String {
        let on = agents.filter(\.connected).map(\.title)
        return on.isEmpty ? "No agent connected yet" : on.joined(separator: " · ")
    }
}

// MARK: - Stops

enum StopText {
    /// What was touched, in plain words ("your SSH key", "an environment file (.env)").
    static func thing(path resource: String, agentTitle: String = "an agent", tier: Int = 1, note: String? = nil) -> String {
        let r = resource.lowercased()
        let name = (resource as NSString).lastPathComponent
        var t: String
        if r.contains("/.kai/") || r.hasSuffix("/.kai") { t = "Kai's own settings" }
        else if tier >= 4 { t = "\(agentTitle)'s Kai settings" }
        else if let n = note, !n.isEmpty { t = "this Mac's certificate trust settings" }
        else if r.contains("/.ssh/") { t = "your SSH key" }
        else if r.contains("/.aws/") { t = "your AWS credentials" }
        else if r.contains("/gcloud/") { t = "your Google Cloud credentials" }
        else if r.contains("/.kube/") { t = "your Kubernetes credentials" }
        else if r.contains("/.docker/") { t = "your Docker login" }
        else if r.contains("/.gnupg/") { t = "your GPG keys" }
        else if r.hasSuffix("/.netrc") || r.hasSuffix("/.npmrc") || r.hasSuffix("/.pypirc") { t = "a saved login (\(name))" }
        else if name.hasPrefix(".env") { t = "an environment file (\(name))" }
        else if r.hasSuffix(".pem") || r.hasSuffix(".key") || name.hasPrefix("id_") { t = "a key file" }
        else { t = "a protected file (\(name))" }
        let temp = resource.contains("/var/folders/") || resource.hasPrefix("/tmp/") || resource.hasPrefix("/private/tmp/")
        return temp ? t + " in a temporary folder" : t
    }

    /// "read", "change", "connect to", "run a command with".
    static func verb(op: String) -> String {
        switch op {
        case "connect", "connection": return "connect to"
        case "open", "readdir", "read": return "read"
        case "unlink": return "delete"
        case "rename": return "move"
        case "mcp": return "use"
        case "command": return "run"
        default: return "change"
        }
    }

    /// One sentence with the agent, the file and the reason:
    /// "Codex tried to read your SSH key. Kai stopped it."
    static func sentence(agent: String, verb: String, thing: String) -> String {
        let who = agent.isEmpty ? "An agent" : agent
        return "\(who) tried to \(verb) \(thing). Kai stopped it."
    }

    /// The same sentence for a recorded stop (a hook, wall or storage record).
    /// A command shows why it was stopped, never the command line.
    static func sentence(_ e: AuditEvent) -> String {
        if let s = e.stopSentence { return s }
        let who = e.agentName
        if e.isNetwork {
            let host = e.blockedSite ?? e.target ?? "a site"
            return sentence(agent: who, verb: "connect to", thing: host)
        }
        if e.isPrompt { return sentence(agent: who, verb: "send", thing: "a secret in a prompt") }
        let path = e.excerpt
        switch e.actionLabel {
        case "Command":
            // preview.4: why, not which program ("mkdir" says nothing to most people)
            return sentence(agent: who, verb: "run", thing: "a command" + (StopReason.of(e).map { " (\($0.phrase(content: false)))" } ?? ""))
        case "Tool call": return sentence(agent: who, verb: "use", thing: "a tool")
        case "File edit": return sentence(agent: who, verb: "change", thing: fileThing(path))
        default: return sentence(agent: who, verb: "read", thing: fileThing(path))
        }
    }

    private static func fileThing(_ path: String?) -> String {
        guard let p = path, p.contains("/") || p.hasPrefix(".") else { return "a protected file" }
        return thing(path: p.hasPrefix("/") || p.hasPrefix("~") ? p : "/" + p)
    }
}

enum StopCardRule {
    /// A .env-style file: Kai tells agents to use `kai run -- <command>`, so
    /// the agent already has another way and needs no card.
    static func isEnvFile(_ path: String?) -> Bool {
        guard let p = path, !p.isEmpty else { return false }
        let name = (p as NSString).lastPathComponent.lowercased()
        guard name.hasPrefix(".env") else { return false }
        return !(name.hasSuffix(".example") || name.hasSuffix(".sample") || name.hasSuffix(".template"))
    }

    /// Whether a stop gets a card (Keep blocked · Allow once). No card when it
    /// can't be allowed, when the agent already has another way (an .env
    /// stop: `kai run`), or when Kai stopped Kai (diagnostics only). Every one
    /// is still recorded and listed in Activity.
    static func showsCard(canAllow: Bool, path: String?, isAgent: Bool, isKaiSelfBlock: Bool) -> Bool {
        if isKaiSelfBlock { return false }
        if !canAllow { return false }
        if isAgent && isEnvFile(path) { return false }
        return true
    }
}

/// Repeats of the same stop become one row with a count.
struct StopGroup<T> {
    let rep: T
    let count: Int
}

enum StopGrouping {
    /// In first-seen order; the representative is the first one seen (pass
    /// newest first to show the latest).
    static func group<T>(_ items: [T], tries: (T) -> Int = { _ in 1 }, key: (T) -> String) -> [StopGroup<T>] {
        var order: [String] = []
        var first: [String: T] = [:]
        var counts: [String: Int] = [:]
        for it in items {
            let k = key(it)
            if first[k] == nil { order.append(k); first[k] = it }
            counts[k, default: 0] += tries(it)
        }
        return order.map { StopGroup(rep: first[$0]!, count: counts[$0]!) }
    }

    /// "Codex tried to read your SSH key. Kai stopped it. (3 times)"
    static func line(_ sentence: String, count: Int) -> String {
        count > 1 ? sentence + " (\(count) times)" : sentence
    }
}

/// A kai-mask record: "3 values hidden: NAME1, NAME2, NAME3" → 3 and the names.
enum MaskedRecord {
    static func parse(_ detail: String) -> (count: Int, names: [String])? {
        let scanner = detail.split(separator: " ", maxSplits: 1)
        guard let first = scanner.first, let n = Int(first), n > 0 else { return nil }
        let names = detail.components(separatedBy: ": ").dropFirst().joined(separator: ": ")
            .split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        return (n, names)
    }

    /// "Kai hid 3 values from Claude Code's command" (names only, never values).
    static func title(agent: String, count: Int) -> String {
        "Kai hid \(count) value\(count == 1 ? "" : "s") from \(agent.isEmpty ? "an agent" : agent)"
    }
}
