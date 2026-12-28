// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// 2.0.1: what the Files check asks the owner about: a login tool Kai can't
// confirm, and a project's private keys. The words and the grouping; signing
// is in ToolApprovals.swift. Foundation only (tests/app/tools_main.swift).
import Foundation

/// One request the Files check wrote (~/.kai/pending-tools).
struct ToolRequest: Decodable, Identifiable, Equatable {
    let id: String
    let kind: String              // "tool-copy" | "tool-day" | "tool-session" | "project-keys"
    let ts: Int
    let agent: String
    var tool: String? = nil
    var exe: String? = nil
    var command: String? = nil
    var fingerprint: String? = nil
    var script: String? = nil
    var session: String? = nil
    var project: String? = nil
    var blob: String? = nil
    var file: String? = nil
    var agent_made: Bool? = nil
}

/// A tool to approve: an exact copy, kept until it changes, or (daily) one that
/// runs as a script and can't be pinned.
struct ToolCopy: Identifiable, Equatable, Codable {
    let name: String
    let command: String           // what the owner runs
    let exe: String               // the file itself
    let fingerprint: String
    var changed = false           // the owner allowed an earlier copy
    var daily = false
    var script = ""               // daily: what the interpreter runs
    var id: String { name + "|" + command }
    /// The file whose date is shown.
    var file: String { daily && script.hasPrefix("/") ? script : command }
}

/// A private key in a project, by its content.
struct ProjectKey: Identifiable, Equatable {
    enum Git: Equatable { case tracked, untracked, ignored }
    let file: String              // inside the project
    let blob: String
    let git: Git
    var id: String { file }
}
struct ProjectKeys: Identifiable, Equatable {
    let root: String
    let agent: String
    let keys: [ProjectKey]
    var id: String { root }
    var name: String { (root as NSString).lastPathComponent }
    /// Selected at first: the ones Git tracks. A file Git ignores or doesn't
    /// know is more likely a real key, so the owner picks it.
    var preselected: Set<String> { Set(keys.filter { $0.git == .tracked }.map(\.file)) }
}

enum ToolText {
    /// "GitHub CLI" for gh: the app sets it to libkai's own names.
    static var title: (String) -> String = { $0 }

    static func agent(_ a: String) -> String {
        switch a.replacingOccurrences(of: " (delegated)", with: "") {
        case "claude": return "Claude Code"
        case "codex": return "Codex"
        case "cursor", "grok": return "Grok Build"
        case "": return "An AI agent"
        case let s: return s.prefix(1).uppercased() + s.dropFirst()
        }
    }
    static func list(_ names: [String]) -> String {
        switch names.count {
        case 0: return ""
        case 1: return names[0]
        default: return names.dropLast().joined(separator: ", ") + " and " + names.last!
        }
    }
    /// "with your GitHub login"
    static func login(_ tool: String) -> String {
        switch tool {
        case "gh", "git": return "your GitHub login"
        case "glab": return "your GitLab login"
        case "npm", "yarn", "pnpm": return "your npm login"
        case "aws", "eksctl": return "your AWS login"
        case "gcloud", "gsutil", "bq": return "your Google Cloud login"
        case "az": return "your Azure login"
        default: return "your saved login"
        }
    }

    static func toolsTitle(_ c: [ToolCopy], agent a: String?, first: Bool) -> String {
        if first { return "AI agents can use \(c.count == 1 ? "this login tool" : "these \(c.count) login tools") on your Mac" }
        if c.count == 1, let t = c.first {
            return "\(agent(a ?? "")) wants to use \(title(t.name)) with \(login(t.name))."
        }
        return "\(agent(a ?? "")) wants to use tools with your saved logins."
    }
    static func toolsBody(_ c: [ToolCopy], first: Bool, days: Int = 7) -> String {
        let one = c.count == 1
        var s = one ? "Kai can't verify this copy." : "Kai can't verify these copies."
        if first {
            s += " \(one ? "It keeps" : "They keep") working until you choose, for \(max(days, 1)) more day\(max(days, 1) == 1 ? "" : "s")."
        } else if c.allSatisfy(\.changed) {
            s = one ? "It changed since you allowed it." : "They changed since you allowed them."
        }
        s += " Allow \(one ? "it" : "them") if you installed \(one ? "it" : "them")."
        let daily = c.filter(\.daily).count
        if daily == 0 { s += " Kai asks again when \(one ? "it" : "one of them") changes." }
        else if daily == c.count { s += " Kai asks once a day, because other files can change what \(one ? "it does" : "they do")." }
        else { s += " Kai asks again when one changes, and once a day for the ones marked daily." }
        return s
    }
    static func toolsReason(_ c: [ToolCopy]) -> String {
        "let AI agents use \(list(c.map { title($0.name) })) with your saved logins"
    }
    /// "changed today", "changed Dec 27"
    static func changedAt(_ d: Date?, now: Date = Date()) -> String {
        guard let d else { return "" }
        let days = Calendar.current.dateComponents([.day], from: Calendar.current.startOfDay(for: d), to: Calendar.current.startOfDay(for: now)).day ?? 0
        if days <= 0 { return "changed today" }
        if days == 1 { return "changed yesterday" }
        let f = DateFormatter(); f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = days < 300 ? "MMM d" : "MMM d, yyyy"
        return "changed " + f.string(from: d)
    }
    static func isRecent(_ d: Date?, now: Date = Date()) -> Bool { d.map { now.timeIntervalSince($0) < 7 * 86_400 } ?? false }

    static func agentMadeTitle(_ r: ToolRequest) -> String { "Kai blocked a copy of \(title(r.tool ?? "a tool")) that an AI agent made or changed." }
    static func agentMadeBody(_ r: ToolRequest) -> String {
        "It tried to use \(login(r.tool ?? "")). Kai can't offer to allow it. If you want this tool, install it again yourself, from its maker."
    }

    static func sessionTitle(_ r: ToolRequest) -> String { "\(agent(r.agent)) wants to use \(title(r.tool ?? "a wallet tool")) with your wallet." }
    static func sessionBody(_ r: ToolRequest) -> String {
        "It can move money. Kai can't verify this copy. Allow it only if you asked for this. It ends with this session, and Kai never remembers it."
    }

    static func keysTitle(_ p: ProjectKeys) -> String {
        p.keys.count == 1 ? "\(p.name) has a key file. Is it a test key?" : "\(p.name) has \(p.keys.count) key files. Are they test keys?"
    }
    static func keysBody(_ p: ProjectKeys) -> String { "Agents will be able to read \(p.keys.count == 1 ? "it" : "them")." }
    static func keysReason(_ name: String, _ n: Int) -> String { "let AI agents read \(n == 1 ? "1 test key" : "\(n) test keys") in \(name)" }
}

enum ToolList {
    /// One list for one Touch ID: the tools waiting and the approved ones that
    /// changed. The newest request for a tool wins; an approved or kept-blocked
    /// one isn't asked about. When a daily tool waits, yesterday's others join it.
    static func tools(requests: [ToolRequest], changed: [ToolCopy], daily: [ToolCopy] = [],
                      settled: Set<String>) -> [ToolCopy] {
        var by: [String: ToolCopy] = [:], order: [String] = []
        func add(_ c: ToolCopy) {
            guard !settled.contains(c.name + "|" + c.fingerprint) else { return }
            if by[c.id] == nil { order.append(c.id) }
            by[c.id] = c
        }
        for r in requests.sorted(by: { $0.ts < $1.ts }) where (r.kind == "tool-copy" || r.kind == "tool-day") && r.agent_made != true {
            guard let n = r.tool, let e = r.exe, let f = r.fingerprint else { continue }
            let day = r.kind == "tool-day", s = r.script ?? ""
            let c = day ? (s.hasPrefix("/") ? s : e) : (r.command ?? e)
            add(ToolCopy(name: n, command: c, exe: e, fingerprint: f,
                         changed: changed.contains { $0.name == n && $0.command == c }, daily: day, script: s))
        }
        let askedDaily = by.values.contains(where: \.daily)
        for c in changed where by[c.id] == nil { add(c) }
        if askedDaily { for c in daily where by[c.id] == nil { add(c) } }
        return order.compactMap { by[$0] }
    }
}

/// The private keys of a project, from Git's own lists.
enum ProjectKeyList {
    static let patterns = ["*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore"]
    static func isKeyName(_ p: String) -> Bool {
        let l = p.lowercased()
        return patterns.contains { l.hasSuffix($0.dropFirst()) }
    }
    static let limit = 5_000

    /// (file, state) for the key-named files. `git` runs one git command in the
    /// project; nil = no Git here, or it failed.
    static func files(root: String, git: ([String]) -> String?) -> [(String, ProjectKey.Git)] {
        let specs = patterns.map { ":(icase,glob)**/" + $0 }
        var out: [(String, ProjectKey.Git)] = [], seen = Set<String>()
        func add(_ text: String, _ g: ProjectKey.Git) {
            for f in text.split(separator: "\0").map(String.init) where out.count < limit && isKeyName(f) && seen.insert(f).inserted { out.append((f, g)) }
        }
        if let t = git(["ls-files", "-z", "--"] + specs) {
            add(t, .tracked)
            if let u = git(["ls-files", "-z", "-o", "--exclude-standard", "--"] + specs) { add(u, .untracked) }
            if let i = git(["ls-files", "-z", "-o", "-i", "--exclude-standard", "--"] + specs) { add(i, .ignored) }
            return out
        }
        // an archive has no Git lists: its own files count as part of it
        guard let e = FileManager.default.enumerator(atPath: root) else { return [] }
        for case let f as String in e where isKeyName(f) && out.count < limit {
            if e.fileAttributes?[.type] as? FileAttributeType == .typeRegular { out.append((f, .tracked)) }
        }
        return out.sorted { $0.0 < $1.0 }
    }
}
