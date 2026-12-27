// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// 0.5: where an agent's logo comes from, in order: the icon of the agent's
// own installed app, else the official mark bundled in Assets.xcassets
// (sources and licences in THIRD_PARTY_NOTICES.md), else (preview.3) a
// neutral terminal icon. Never initials, a text tile or Kai's logo.
// Foundation only: compiled into the app tests (AgentIcon.swift draws it).
import Foundation

enum AgentIconSource: Equatable {
    case app(URL)
    case bundled(String)
    /// preview.3: an agent with no app and no bundled mark: a terminal symbol.
    case neutral

    /// The SF Symbol drawn for `.neutral`.
    static let neutralSymbol = "terminal"

    /// The installed apps whose icon stands for the agent, most specific first.
    static func bundleIDs(_ agent: String) -> [String] {
        switch agent {
        case "cursor": return ["com.todesktop.230313mzl4w4u92"]            // Grok Build.app (was Cursor.app)
        case "claude": return ["com.anthropic.claudefordesktop"]           // the Claude desktop app
        case "codex": return ["com.openai.codex", "com.openai.chat"]       // the Codex app, else ChatGPT
        default: return []
        }
    }

    /// The bundled official mark (Assets.xcassets), when its licence allows
    /// shipping it; nil for any other agent (never Kai's logo).
    static func bundledName(_ agent: String) -> String? {
        switch agent {
        case "claude": return "AgentClaude"
        case "cursor": return "AgentCursor"
        case "codex": return "AgentOpenAI"
        default: return nil
        }
    }

    /// 0.5.1: marks with a light and a dark variant (black / white). They must
    /// be drawn through the asset catalog for the current appearance: drawn
    /// as a plain NSImage, the black OpenAI mark landed on the dark tile and
    /// Codex showed a blank grey square on Now.
    static func needsAppearance(_ name: String) -> Bool { name == "AgentOpenAI" || name == "AgentCursor" }

    /// `installed(bundleID)` is the app's URL when it's installed (NSWorkspace).
    static func resolve(_ agent: String, installed: (String) -> URL?) -> AgentIconSource {
        for id in bundleIDs(agent) { if let u = installed(id) { return .app(u) } }
        return bundledName(agent).map { .bundled($0) } ?? .neutral
    }
}
