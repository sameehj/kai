// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// preview.3: the protection summary at the top of the mini window and Now
// (ProtectionSummary, from ProtectionModel.swift), built from what is
// running: each wall's measured heartbeat (kai_wall_observed_level) and
// macOS's answer about its extension, the agents' hooks, today's counts
// (kai_masked_today, kai_daily_counts). A row that is off or needs approval
// says so and has one Fix button.
import AppKit
import SwiftUI
import KaiCore

@MainActor
enum ProtectionLive {
    #if DEBUG
    /// make screenshots: fake measurements, never this Mac's.
    static var fixture: ProtectionInputs?
    #endif

    static func inputs(model: AppModel, wall: NetworkWall, storage: StorageWall, agents: AgentsModel) -> ProtectionInputs {
        #if DEBUG
        if let f = fixture { return f }
        #endif
        var values: Int32 = 0, commands: Int32 = 0
        _ = kai_masked_today(&values, &commands)
        let rows = (model.displayAgents(agents) ?? []).filter(\.detected)
        let readings = rows.map { a -> AgentReading in
            let title = LiveCoverage.title(a.name)
            let problem: String? = a.hooks == "failing" ? "\(title) needs repair"
                : a.hooks == "untrusted" ? "\(title) needs one step" : nil
            return AgentReading(name: a.name, title: title, connected: a.hooks == "installed" || a.hooks == "untrusted",
                                problem: problem, turnedOff: AppModel.userTurnedOff(a.name))
        }
        var problem: String? = nil
        if model.cliPath == nil || Lifecycle.programMissing { problem = "Kai's program is missing" }
        else if KaiInstance.isRelease, !FileManager.default.isExecutableFile(atPath: "/usr/local/libexec/kai-mask") {
            problem = "Part of Kai is missing. Install Kai again"
        }
        else if let s = model.status, !s.policy.ok { problem = "Kai's policy has an error" }
        let f = files(storage)
        return ProtectionInputs(files: f, internet: internet(wall), agents: readings,
                                valuesHidden: Int(values), stopped: model.stoppedTodayCount,
                                paused: GrantManager.shared.pauseState(nil) != Int32(KAI_PAUSE_NONE),
                                kaiProblem: problem, limitedText: f == .limited ? StorageWall.limitedText() : nil)
    }

    /// The measured heartbeat wins; macOS's answer says what's missing.
    static func files(_ storage: StorageWall) -> WallReading {
        guard StorageWall.included else { return .notIncluded }
        if let r = updateReading(storage.update.phase) { return r }
        switch kai_wall_truth("storage") {
        case Int32(KAI_WALL_TRUE_NO_ACCESS): return .needsFullDiskAccess
        case Int32(KAI_WALL_TRUE_OLD): return .oldBuild
        case Int32(KAI_WALL_TRUE_LIMITED): return .limited
        default: break
        }
        let level = Int(kai_wall_observed_level("storage"))
        if level >= 1 { return .running(level: level) }
        if storage.needsFullDiskAccess { return .needsFullDiskAccess }
        switch storage.state {
        case .needsApproval: return .needsApproval
        case .checking, .activating: return .starting
        case .failed: return .failed
        case .off: return .off
        case .on: return .running(level: level)
        }
    }

    /// nil: no update under way, or it failed (then the heartbeat says which build runs).
    static func updateReading(_ p: ExtensionUpdate.Phase) -> WallReading? {
        switch p {
        case .updating: return .updating
        case .needsApproval: return .needsApproval
        case .restart: return .restartToUpdate
        case .idle, .failed: return nil
        }
    }

    static func internet(_ wall: NetworkWall) -> WallReading {
        if wall.state != .off {
            if let r = updateReading(wall.update.phase) { return r }
            if kai_wall_truth("network") == Int32(KAI_WALL_TRUE_OLD) { return .oldBuild }
        }
        let level = Int(kai_wall_observed_level("network"))
        if level >= 1 && wall.state != .off { return .running(level: level) }
        switch wall.state {
        case .needsApproval: return .needsApproval
        case .allowFilter: return .allowFilter
        case .checking, .activating: return .starting
        case .failed: return .failed
        case .off: return .off
        case .on: return .running(level: level)
        }
    }

    static func summary(model: AppModel, wall: NetworkWall, storage: StorageWall, agents: AgentsModel) -> ProtectionSummary {
        ProtectionSummary.make(inputs(model: model, wall: wall, storage: storage, agents: agents))
    }
}

/// What a Fix button opens.
@MainActor
enum FixAction {
    static func perform(_ t: FixTarget, row: String, storage: StorageWall, openWindow: OpenWindowAction) {
        switch t {
        case .approveExtension:
            if row == "internet" { NetworkWall.openApprovalSettings() } else { storage.openExtensionApprovalSettings() }
        case .fullDiskAccess: storage.openFullDiskAccessSettings()
        case .setup:
            openWindow(id: "onboarding")
            NSApp.activate(ignoringOtherApps: true)
        case .agents, .protection:
            MainNav.shared.go(.settings(t == .agents ? .agents : .protection))
            openWindow(id: "settings")
            NSApp.activate(ignoringOtherApps: true)
        }
    }
}

/// "Protecting your secrets / Files: On · Internet: Recording / Today: … / agents".
struct ProtectionPanel: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var wall: NetworkWall
    @EnvironmentObject var storage: StorageWall
    @ObservedObject private var agents = AgentsModel.shared
    @Environment(\.openWindow) private var openWindow
    /// The mini window's size; Now draws it larger.
    var compact = true

    var body: some View {
        let s = ProtectionLive.summary(model: model, wall: wall, storage: storage, agents: agents)
        let fine = s.rows.filter { !$0.attention }
        let attention = s.rows.filter(\.attention)
        VStack(alignment: .leading, spacing: compact ? 5 : 7) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(s.title).font(.system(size: compact ? 14 : 19, weight: .semibold))
                    .lineLimit(2).fixedSize(horizontal: false, vertical: true)   // wraps beside the pill, never cut off
                Spacer(minLength: 6)
                HealthPill(text: s.health, attention: s.needsAttention)
            }
            if !fine.isEmpty {
                Text(fine.map(\.line).joined(separator: " · "))
                    .font(.system(size: compact ? 12.5 : 13.5)).foregroundStyle(Theme.soft)
            }
            ForEach(attention) { r in
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.circle.fill").font(.system(size: 11)).foregroundStyle(Theme.amber)
                    Text(r.line).font(.system(size: compact ? 12.5 : 13.5)).foregroundStyle(Theme.amber)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 4)
                    if let fix = r.fix {
                        Button("Fix") { FixAction.perform(fix, row: r.id, storage: storage, openWindow: openWindow) }
                            .buttonStyle(LimeButtonStyle(subtle: true))
                            .help(Self.fixHelp(fix))
                    }
                }
            }
            Text(s.todayLine).font(.system(size: compact ? 12 : 13)).foregroundStyle(Theme.muted)
            HStack(spacing: 6) {
                ForEach(connected, id: \.self) { AgentLogo(agent: $0, size: compact ? 14 : 16) }
                Text(s.agentsLine).font(.system(size: compact ? 12 : 13)).foregroundStyle(Theme.muted).lineLimit(1)
            }
        }
        .padding(compact ? 12 : 18)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.surface, in: RoundedRectangle(cornerRadius: compact ? 11 : 13, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: compact ? 11 : 13, style: .continuous)
            .stroke(s.needsAttention ? Theme.amber.opacity(0.45) : Theme.border))
    }

    private var connected: [String] {
        #if DEBUG
        if let f = ProtectionLive.fixture { return f.agents.filter(\.connected).map(\.name) }
        #endif
        return (model.displayAgents(agents) ?? [])
            .filter { $0.detected && ($0.hooks == "installed" || $0.hooks == "untrusted") }.map(\.name)
    }

    static func fixHelp(_ t: FixTarget) -> String {
        switch t {
        case .approveExtension: return "Opens System Settings, where you approve Kai's extension."
        case .fullDiskAccess: return "Opens System Settings → Full Disk Access. Turn Kai on there."
        case .setup: return "Opens Kai's Setup."
        case .agents: return "Opens Settings → Agents."
        case .protection: return "Opens Settings → Protection."
        }
    }
}

struct HealthPill: View {
    let text: String
    let attention: Bool
    var body: some View {
        let c = attention ? Theme.amber : Theme.teal
        HStack(spacing: 5) {
            Circle().fill(c).frame(width: 7, height: 7)
            Text(text).font(.system(size: 11.5, weight: .medium)).foregroundStyle(c)
        }
        .padding(.horizontal, 9).padding(.vertical, 3)
        .background(c.opacity(0.10), in: Capsule())
        .fixedSize()
    }
}
