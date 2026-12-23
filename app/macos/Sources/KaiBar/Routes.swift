// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// 0.5: where a page name or a kai:// link goes. Settings sub-pages, the
// window's pages, and redirects for names older Kais saved or linked
// ("decisions" and "agents" were window pages until 0.5). Foundation only:
// compiled into the app tests.
import Foundation

/// preview.3: three pages. Protection (Files, Internet recording, Blocked
/// websites, Files you added), Agents (found agents, Add agent, Programs you
/// answered for), General (open at login, notifications, updates,
/// diagnostics, uninstall).
enum SettingsPage: String, CaseIterable, Identifiable {
    case protection, agents, general
    var id: String { rawValue }
    /// A page saved or linked by an older Kai ("files", "internet", "rules", ...).
    init(stored raw: String) {
        switch raw.lowercased() {
        case "files", "storage", "internet", "network", "rules", "decisions", "exceptions", "checks", "company":
            self = .protection
        case "agentcontrol", "agent-control", "agent", "permissions": self = .agents
        case "ask", "askkai", "ask-kai", "model", "advanced", "uninstall", "app": self = .general
        default: self = SettingsPage(rawValue: raw.lowercased()) ?? .protection
        }
    }
    var title: String {
        switch self {
        case .protection: return "Protection"
        case .agents: return "Agents"
        case .general: return "General"
        }
    }
    var icon: String {
        switch self {
        case .protection: return "lock.shield"
        case .agents: return "person.2"
        case .general: return "gearshape"
        }
    }
}

/// Where a kai:// link opens.
enum KaiRoute: Equatable {
    case now
    case activity(stopsOnly: Bool)
    case ask
    case settings(SettingsPage)

    /// kai://settings/<page>, kai://now, kai://activity, kai://activity/stops,
    /// kai://ask; old kai://decisions and kai://agents (0.4 pages) redirect.
    static func from(_ url: URL) -> KaiRoute? {
        guard url.scheme == "kai", let host = url.host?.lowercased() else { return nil }
        let path = url.path.trimmingCharacters(in: CharacterSet(charactersIn: "/")).lowercased()
        switch host {
        case "settings":
            // A stops link from 0.4's Decisions page lands on Activity → Stops.
            if path == "decisions/stops" { return .activity(stopsOnly: true) }
            return .settings(SettingsPage(stored: path.split(separator: "/").first.map(String.init) ?? ""))
        case "now", "home": return .now
        case "activity": return .activity(stopsOnly: path == "stops")
        case "decisions": return .activity(stopsOnly: true)
        case "agents": return .settings(.agents)
        case "ask", "ask-kai": return .ask
        default: return nil
        }
    }

    /// A window page name an older Kai saved ("agents", "decisions").
    static func fromSavedPage(_ raw: String) -> KaiRoute {
        switch raw {
        case "activity": return .activity(stopsOnly: false)
        case "decisions": return .activity(stopsOnly: true)
        case "agents": return .settings(.agents)
        case "ask": return .ask
        case "settings": return .settings(.general)
        default: return .now
        }
    }
}
