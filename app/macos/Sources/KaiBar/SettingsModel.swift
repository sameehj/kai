// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// preview.3 Settings (Protection · Agents · General): the hidden settings that
// differ from the default, and the programs the user answered for.
// Foundation only: compiled into the app tests (tests/app/preview3_main.swift).
import Foundation

// MARK: - Settings: what isn't shown any more

/// preview.3 Settings shows Files and Internet; the other policy switches
/// (the six secret switches, recording, scan size, the gateway port) live
/// on in the policy file and the CLI. A value that differs from the default
/// is never changed; it is counted on one row, "Custom settings: 2".
enum CustomSettings {
    /// The defaults, as src/manage.c's SWITCHES table has them.
    static let hiddenDefaults: [(key: String, value: String)] = [
        ("secrets", "redact"), ("on_prompt_secret", "block"), ("on_file_secret", "ask"), ("on_upload", "block"),
        ("on_fetch", "allow"), ("injection", "warn"), ("audit_context", "on"), ("record_activity", "on"),
        ("max_scan_bytes", "2000000"), ("gateway_port", "8787"),
    ]

    struct Difference: Equatable, Identifiable {
        let key: String
        let value: String
        let defaultValue: String
        var id: String { key }
        var title: String { CustomSettings.title(key) }
    }

    static func differences(_ switches: [String: String]) -> [Difference] {
        hiddenDefaults.compactMap { d in
            guard let v = switches[d.key], !v.isEmpty, v != d.value else { return nil }
            return Difference(key: d.key, value: v, defaultValue: d.value)
        }
    }

    /// nil when nothing differs: the row isn't shown.
    static func rowText(_ count: Int) -> String? { count > 0 ? "Custom settings: \(count)" : nil }

    static func title(_ key: String) -> String {
        switch key {
        case "secrets": return "Secrets found in text"
        case "on_prompt_secret": return "Secret typed into a prompt"
        case "on_file_secret": return "Agent reads a file with secrets"
        case "on_upload": return "Command that looks like an upload"
        case "on_fetch": return "Agent fetches a web page"
        case "injection": return "Prompt injection in tool results"
        case "audit_context": return "Show what was blocked"
        case "record_activity": return "Keep a list of what agents do"
        case "max_scan_bytes": return "How much text Kai checks"
        case "gateway_port": return "AI gateway port"
        default: return key
        }
    }

    /// A policy a company manages (installed by an MDM profile or an admin),
    /// shown as managed, never as custom.
    static func isManaged(source: String) -> Bool {
        source.contains("/Library/Managed Preferences/") || source.hasPrefix("/Library/Application Support/Kai/")
            || source.lowercased().hasPrefix("managed")
    }
}

// MARK: - Programs you answered for

/// "<App> talks to an AI service. Is it an AI agent?": the app stores the
/// answers in <kai home>/registry/answered-programs.json.
struct AnsweredProgram: Decodable, Equatable, Identifiable {
    let path: String
    let name: String
    let answer: String
    let ts: Double?
    var id: String { path }
    var isAgent: Bool { answer == "agent" }
    var answerWords: String { isAgent ? "Protected as an agent" : "Not an agent" }
}

enum AnsweredPrograms {
    /// Absent or unreadable: no list (the section shows nothing).
    static func parse(_ data: Data?) -> [AnsweredProgram] {
        guard let data, let list = try? JSONDecoder().decode([AnsweredProgram].self, from: data) else { return [] }
        return list.filter { !$0.path.isEmpty && ($0.answer == "agent" || $0.answer == "not-agent") }
            .sorted { ($0.ts ?? 0) > ($1.ts ?? 0) }
    }
}
