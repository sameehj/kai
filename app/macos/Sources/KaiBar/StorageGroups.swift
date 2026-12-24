// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// 2.0 Storage Wall: the protected groups (Settings → Storage protection), the
// category words storage records carry (kai_sw_category_word and the group
// keys), and which tools may use a group's files. Read from `kai storage
// group list`; when that fails the list is shown read-only with "unknown"
// state, never a guess. Foundation only (tests/app/storage2_main.swift).
import Foundation

enum StorageGroups {
    /// What Kai knows about one group's state.
    enum State: String, Equatable { case on, off, unknown }

    struct Group: Equatable, Identifiable {
        let key: String
        let label: String
        let locked: Bool
        var state: State
        var id: String { key }
    }

    /// The groups, in Settings order. Locked groups can't be switched off.
    static let known: [(key: String, label: String, locked: Bool)] = [
        ("ssh", "SSH and signing keys", true),
        ("gpg", "GPG keys", true),
        ("cloud", "Cloud credentials", false),
        ("kube", "Kubernetes and containers", false),
        ("git-host", "Git host logins", false),
        ("pkg-registry", "Package registry tokens", false),
        ("deploy", "Deploy and infrastructure CLIs", false),
        ("ai-login", "AI logins", true),
        ("dotenv", ".env files", false),
        ("keystore", "Key stores", true),
        ("browser", "Browser sessions and passwords", false),
        ("wallet", "Crypto wallets", false),
        ("shell-history", "Shell history", false),
        ("agent-control", "Agent settings", false),
        ("mcp", "MCP configuration", false),
        ("kai", "Kai's own files", true),
        ("persistence", "Login items and startup jobs", false),
        ("shell-startup", "Shell startup files", false),
        ("tool-config", "Tool configs that run code", false),
        ("editor-ext", "Editor extensions", false),
    ]

    static let lockedNote = "Always on: Kai can't switch this off."

    /// Every known group with an unknown state (the list when `kai storage
    /// group list` is missing or failed).
    static var unknownList: [Group] { known.map { Group(key: $0.key, label: $0.label, locked: $0.locked, state: .unknown) } }

    static func label(_ key: String) -> String? { known.first { $0.key == key }?.label }
    static func isLocked(_ key: String) -> Bool { known.first { $0.key == key }?.locked ?? false }

    // MARK: kai storage group list

    /// Parse `kai storage group list`. Tolerant: JSON (an array of objects
    /// with key/label/on|state/locked), or one group per line with the key
    /// first, then the label, "on"/"off" and "locked" in any order,
    /// separated by tabs or runs of spaces. Lines that aren't a group are
    /// skipped. nil when nothing parsed (the caller then shows unknownList).
    static func parseList(_ text: String) -> [Group]? {
        if let g = parseJSON(text) { return merged(g) }
        var found: [Group] = []
        for raw in text.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty, !line.hasPrefix("#") else { continue }
            let fields: [String]
            if line.contains("\t") {
                fields = line.split(separator: "\t").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
            } else {
                fields = splitOnRuns(line)
            }
            guard let key = fields.first?.lowercased(), isKey(key) else { continue }
            var state: State? = nil
            var locked = false
            var labelParts: [String] = []
            for f in fields.dropFirst() {
                let w = f.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "()[],"))
                switch w {
                case "on", "enabled", "protected": state = .on
                case "off", "disabled": state = .off
                case "locked", "always on", "always-on": locked = true
                case "unlocked", "-": break
                case let x where x.hasPrefix("locked=") || x.hasPrefix("locked:"):
                    let v = x.dropFirst("locked=".count).trimmingCharacters(in: .whitespaces)
                    locked = ["1", "yes", "true"].contains(v)
                default:
                    // a single-space-separated line: state words may trail the label
                    var words = f.split(separator: " ").map(String.init)
                    while let last = words.last?.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "()[],")),
                          ["on", "off", "locked"].contains(last) {
                        if last == "locked" { locked = true } else if state == nil { state = last == "on" ? .on : .off }
                        words.removeLast()
                    }
                    if !words.isEmpty { labelParts.append(words.joined(separator: " ")) }
                }
            }
            guard state != nil || locked else { continue }   // a header line ("KEY LABEL STATE")
            let label = labelParts.joined(separator: " ")
            let lockedFinal = locked || isLocked(key)
            found.append(Group(key: key, label: label.isEmpty ? (Self.label(key) ?? key) : label,
                               locked: lockedFinal, state: lockedFinal ? .on : (state ?? .unknown)))
        }
        return found.isEmpty ? nil : merged(found)
    }

    /// The known groups in order with the parsed state; a known group the
    /// output didn't mention is unknown; new keys are kept at the end.
    static func merged(_ parsed: [Group]) -> [Group] {
        var out = known.map { k -> Group in
            if let p = parsed.first(where: { $0.key == k.key }) {
                let locked = k.locked || p.locked
                return Group(key: k.key, label: k.label, locked: locked, state: locked ? .on : p.state)
            }
            return Group(key: k.key, label: k.label, locked: k.locked, state: .unknown)
        }
        for p in parsed where !known.contains(where: { $0.key == p.key }) { out.append(p) }
        return out
    }

    private static func parseJSON(_ text: String) -> [Group]? {
        guard let data = text.data(using: .utf8),
              let any = try? JSONSerialization.jsonObject(with: data) else { return nil }
        let arr: [[String: Any]]
        if let a = any as? [[String: Any]] { arr = a }
        else if let o = any as? [String: Any], let a = o["groups"] as? [[String: Any]] { arr = a }
        else { return nil }
        let g: [Group] = arr.compactMap { o in
            guard let key = (o["key"] as? String)?.lowercased(), isKey(key) else { return nil }
            var state: State = .unknown
            if let b = o["on"] as? Bool { state = b ? .on : .off }
            else if let s = (o["state"] as? String)?.lowercased() { state = s == "on" ? .on : s == "off" ? .off : .unknown }
            let locked = (o["locked"] as? Bool) ?? false
            return Group(key: key, label: (o["label"] as? String) ?? label(key) ?? key, locked: locked, state: state)
        }
        return g.isEmpty ? nil : g
    }

    private static func isKey(_ s: String) -> Bool {
        !s.isEmpty && s.count <= 40 && s.allSatisfy { ($0.isLetter && $0.isLowercase) || $0.isNumber || $0 == "-" || $0 == "_" }
            && !["key", "group", "groups"].contains(s)
    }

    /// Split on tabs or runs of 2+ spaces; a line with single spaces only is
    /// split into key + the rest.
    private static func splitOnRuns(_ line: String) -> [String] {
        var parts: [String] = []
        var cur = ""
        var spaces = 0
        for ch in line {
            if ch == " " { spaces += 1; continue }
            if spaces >= 2 { if !cur.isEmpty { parts.append(cur) }; cur = "" }
            else if spaces == 1 { cur.append(" ") }
            spaces = 0
            cur.append(ch)
        }
        if !cur.isEmpty { parts.append(cur) }
        if parts.count == 1, let sp = line.firstIndex(of: " ") {
            return [String(line[..<sp]), line[line.index(after: sp)...].trimmingCharacters(in: .whitespaces)]
        }
        return parts
    }

    /// The command a toggle runs: `kai storage group <key> on|off`.
    static func toggleArgs(_ key: String, on: Bool) -> [String] { ["storage", "group", key, on ? "on" : "off"] }
    static let listArgs = ["storage", "group", "list"]

    // MARK: category words (storage records)

    /// The category word in a storage record: the fingerprint "<word>:<hash>"
    /// (in `match` or `target`), else the rule when it is a bare word. Lower
    /// case; nil when the record names none.
    static func categoryWord(match: String?, target: String?, rule: String) -> String? {
        for s in [match, target].compactMap({ $0 }) {
            if let i = s.firstIndex(of: ":") {
                let w = s[..<i].lowercased()
                if isKey(w) { return w }
            }
        }
        let r = rule.lowercased()
        if knownWords.contains(r) { return r }
        return nil
    }

    /// The group a category word belongs to (the C side's
    /// kai_sw_category_word, or a group key itself). nil when unknown.
    static func group(forWord w: String) -> String? {
        switch w {
        case "ssh-key", "ssh", "ssh-authorized-keys", "signing-key": return "ssh"
        case "gpg", "gpg-key": return "gpg"
        case "cloud", "cloud-credentials": return "cloud"
        case "kube", "kube-config", "container", "docker": return "kube"
        case "git-host", "git-credentials": return "git-host"
        case "pkg-registry", "package-registry": return "pkg-registry"
        case "deploy": return "deploy"
        case "ai-login": return "ai-login"
        case "dotenv", "env-file": return "dotenv"
        case "keystore", "key-store": return "keystore"
        case "browser", "browser-session", "browser-data": return "browser"
        case "wallet", "crypto-wallet": return "wallet"
        case "keychain": return "keychain"
        case "shell-history": return "shell-history"
        case "agent-settings", "agent-control": return "agent-control"
        case "mcp", "mcp-config": return "mcp"
        case "kai", "kai-state": return "kai"
        case "launch-agents", "persistence", "login-item": return "persistence"
        case "shell-startup", "shell-rc": return "shell-startup"
        case "tool-config": return "tool-config"
        case "editor-ext", "editor-extension": return "editor-ext"
        default: return nil
        }
    }

    static let knownWords: Set<String> = [
        "ssh-key", "ssh", "ssh-authorized-keys", "gpg", "cloud", "cloud-credentials", "kube", "kube-config",
        "git-host", "pkg-registry", "deploy", "ai-login", "dotenv", "keystore", "browser", "keychain",
        "shell-history", "agent-settings", "agent-control", "mcp", "kai", "kai-state", "launch-agents",
        "persistence", "shell-startup", "tool-config", "editor-ext", "token-print", "protected-folder",
        "browser-data", "wallet", "crypto-wallet",
    ]

    // MARK: tools that may use a group's files

    /// Who may use a credential group as its owner, in words, and what the
    /// group is called in that sentence. nil when no tool may (".env files").
    static func owners(_ group: String) -> (tools: [String], what: String)? {
        switch group {
        case "git-host": return (["git", "gh"], "your Git host login")
        case "cloud": return (["aws", "gcloud", "az"], "your cloud credentials")
        case "kube": return (["kubectl", "docker"], "your Kubernetes and container logins")
        case "ssh": return (["ssh", "git"], "your SSH keys")
        case "pkg-registry": return (["npm", "pip"], "your package registry tokens")
        default: return nil
        }
    }

    /// The tool-use exception, said once in Ask's first answer for a storage
    /// stop: "`git` and `gh` may use your Git host login; other programs may
    /// not read it." nil for groups no tool may use.
    static func toolUseLine(group: String) -> String? {
        if group == "ai-login" {
            return "Each AI agent may use its own login; other programs, other agents included, may not read it."
        }
        guard let o = owners(group) else { return nil }
        let names = o.tools.map { "`\($0)`" }
        let who = names.count == 1 ? names[0]
            : names.dropLast().joined(separator: ", ") + " and " + names.last!
        let them = o.what.hasSuffix("s") ? "them" : "it"
        return "\(who) may use \(o.what); other programs may not read \(them)."
    }
}
