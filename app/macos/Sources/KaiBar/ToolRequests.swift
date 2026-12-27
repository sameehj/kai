// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// 2.0.1: what the Files check asks the owner about: a login tool Kai can't
// confirm, and a project's private keys. The words and the grouping; signing
// is in ToolApprovals.swift. Foundation only (tests/app/tools_main.swift).
import Foundation

/// One request the Files check wrote (~/.kai/pending-tools).
struct ToolRequest: Decodable, Identifiable, Equatable {
    let id: String
    let kind: String              // "tool-copy" | "tool-session" | "project-keys"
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
}

/// A copy to approve: new, or an approved tool that changed.
struct ToolCopy: Identifiable, Equatable {
    let name: String
    let command: String           // what the owner runs
    let exe: String               // the file itself
    let fingerprint: String
    let changed: Bool
    var id: String { name + "|" + command }
}

enum ToolText {
    static func agent(_ a: String) -> String {
        switch a.replacingOccurrences(of: " (delegated)", with: "") {
        case "claude": return "Claude Code"
        case "codex": return "Codex"
        case "cursor": return "Cursor"
        case "": return "A program"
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
    static func copiesTitle(_ c: [ToolCopy]) -> String {
        let names = list(c.map(\.name))
        if c.allSatisfy(\.changed) { return c.count == 1 ? "\(names) was updated" : "\(c.count) tools were updated" }
        return "Let AI agents use \(names)?"
    }
    static func copiesBody(_ c: [ToolCopy]) -> String {
        (c.allSatisfy(\.changed)
            ? "You allowed an earlier copy. "
            : "It uses your saved login, and its maker didn't sign it, so Kai can't tell a real copy from a fake. ")
        + "Allow only if you installed \(c.count == 1 ? "it" : "these"). Kai asks again when a file changes."
    }
    static func copiesReason(_ c: [ToolCopy]) -> String { "let AI agents use \(list(c.map(\.name))) with your saved logins" }
    static func sessionTitle(_ r: ToolRequest) -> String { "Let \(agent(r.agent)) use \(r.tool ?? "this tool") in this session?" }
    static func sessionBody(_ r: ToolRequest) -> String {
        "\(r.tool ?? "It") uses your saved login. It runs as a script that loads code from other folders, so Kai can't pin "
        + "one copy. Until this session ends, any program that runs as \(r.tool ?? "it") in it can use that login."
    }
    static func keysTitle(_ r: ToolRequest) -> String {
        "Let AI agents read the private keys in \(((r.project ?? "") as NSString).lastPathComponent)?"
    }
    static func keysBody(_ r: ToolRequest) -> String {
        "\(agent(r.agent)) tried to read \(r.file ?? "a key"). Kai couldn't confirm that anyone can download it. "
        + "Allow this if the project's keys are only for testing. It covers every .pem and .key file in this folder, "
        + "for every agent, until you remove it in Settings."
    }
}

enum ToolList {
    /// One list for one Touch ID: the copies waiting and the approved ones that
    /// changed. The newest request for a tool wins; an approved copy isn't asked about.
    static func copies(requests: [ToolRequest], changed: [ToolCopy], approved: Set<String>) -> [ToolCopy] {
        var by: [String: ToolCopy] = [:], order: [String] = []
        func add(_ c: ToolCopy) { if by[c.id] == nil { order.append(c.id) }; by[c.id] = c }
        for r in requests.sorted(by: { $0.ts < $1.ts }) where r.kind == "tool-copy" {
            guard let n = r.tool, let e = r.exe, let f = r.fingerprint, !approved.contains(n + "|" + f) else { continue }
            let c = r.command ?? e
            add(ToolCopy(name: n, command: c, exe: e, fingerprint: f, changed: changed.contains { $0.name == n && $0.command == c }))
        }
        for c in changed where by[c.id] == nil && !approved.contains(c.name + "|" + c.fingerprint) { add(c) }
        return order.compactMap { by[$0] }
    }
}
