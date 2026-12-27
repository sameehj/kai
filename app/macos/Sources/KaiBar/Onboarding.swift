// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// preview.3 Setup: one checklist, shown on first launch and from every Fix
// that needs it. Agents, Files and Internet are equal steps; a step is done
// only when Kai measures it running (the walls' heartbeats via
// ProtectionLive), never because a setting says so. Skip closes it; it
// isn't shown again on its own once finished or skipped.
import SwiftUI

enum Onboarding {
    static let doneKey = "onboardingDone050"
    static var done: Bool { UserDefaults.standard.bool(forKey: doneKey) }
    static func finish() { UserDefaults.standard.set(true, forKey: doneKey) }
}

struct OnboardingView: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var wall: NetworkWall
    @EnvironmentObject var storage: StorageWall
    @ObservedObject private var agents = AgentsModel.shared
    @Environment(\.dismiss) private var dismiss
    @Environment(\.openWindow) private var openWindow
    @State private var tick = Date()

    var body: some View {
        let i = ProtectionLive.inputs(model: model, wall: wall, storage: storage, agents: agents)
        let steps = SetupSteps.make(i)
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 10) {
                Image("KaiLogo").resizable().frame(width: 30, height: 30).accessibilityHidden(true)
                Text("Set up Kai").font(.system(size: 18, weight: .bold))
                Spacer()
                Text("\(steps.filter(\.done).count) of \(steps.count) done").font(.system(size: 11.5)).foregroundStyle(Theme.muted)
            }
            Text(KaiWordsMain.headline).font(.system(size: 13)).foregroundStyle(Theme.soft)
                .fixedSize(horizontal: false, vertical: true)
            VStack(spacing: 0) {
                ForEach(Array(steps.enumerated()), id: \.element.id) { n, s in
                    if n > 0 { Divider() }
                    stepRow(n + 1, s, i)
                }
            }
            .background(Theme.surface, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(Theme.border))
            if (i.internet == .needsApproval || i.internet == .allowFilter)
                && (wall.state == .needsApproval || wall.state == .allowFilter) {
                InternetSetupStep(compact: true)   // where macOS asks, step by step
            }
            Text("Internet is recorded, not blocked: Kai lists where agents connect.")
                .font(.system(size: 11.5)).foregroundStyle(Theme.muted)
            HStack {
                Button("Skip") { close(openKai: false) }.buttonStyle(GhostButtonStyle())
                Spacer()
                Button(steps.allSatisfy(\.done) ? "Open Kai" : "Done for now") { close(openKai: true) }
                    .buttonStyle(LimeButtonStyle())
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(26)
        .frame(width: 540)
        .background(Theme.ink)
        .id(tick)
        .task { await model.refresh(); await agents.refresh(); wall.refresh(); storage.refreshRuntime() }
        .task {
            #if DEBUG
            if ScreenshotFixture.active { return }
            #endif
            while !Task.isCancelled {   // a step turns done by itself once measured
                try? await Task.sleep(nanoseconds: 2_000_000_000)
                wall.refresh(); storage.refreshRuntime(); tick = Date()
            }
        }
    }

    private func stepRow(_ n: Int, _ s: SetupSteps.Step, _ i: ProtectionInputs) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: s.done ? "checkmark.circle.fill" : "\(n).circle")
                .font(.system(size: 18)).foregroundStyle(s.done ? Theme.teal : s.attention ? Theme.amber : Theme.muted)
            VStack(alignment: .leading, spacing: 3) {
                Text(s.title).font(.system(size: 14, weight: .semibold))
                Text(s.detail).font(.system(size: 12)).foregroundStyle(s.attention ? Theme.amber : Theme.muted)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 8)
            if let a = s.action {
                Button(a.title) { run(a, i) }.buttonStyle(LimeButtonStyle(subtle: true))
            }
        }
        .padding(14)
    }

    private func run(_ a: SetupSteps.Action, _ i: ProtectionInputs) {
        switch a {
        case .turnOnFiles: StorageProtection.turnOn(model: model, storage: storage)
        case .turnOnInternet: wall.turnOn()
        case .approveFiles: storage.openExtensionApprovalSettings()
        case .approveInternet: NetworkWall.openApprovalSettings()
        case .fullDiskAccess: storage.openFullDiskAccessSettings()
        case .agents:
            MainNav.shared.go(.settings(.agents))
            openWindow(id: "settings")
        }
    }

    private func close(openKai: Bool) {
        Onboarding.finish()
        if openKai {
            MainNav.shared.page = .now
            openWindow(id: "settings")
            NSApp.activate(ignoringOtherApps: true)
        }
        dismiss()
    }
}

/// The checklist's steps from measured state (Foundation-only logic lives in
/// ProtectionSummary; this maps it to a title, a line and one action).
enum SetupSteps {
    enum Action: Equatable {
        case turnOnFiles, turnOnInternet, approveFiles, approveInternet, fullDiskAccess, agents
        var title: String {
            switch self {
            case .turnOnFiles, .turnOnInternet: return "Turn on"
            case .approveFiles, .approveInternet: return "Open System Settings"
            case .fullDiskAccess: return "Open Full Disk Access"
            case .agents: return "Settings → Agents"
            }
        }
    }
    struct Step: Identifiable {
        let id: String
        let title: String
        let detail: String
        let done: Bool
        let attention: Bool
        let action: Action?
    }

    static func make(_ i: ProtectionInputs) -> [Step] {
        let s = ProtectionSummary.make(i)
        let connected = i.agents.filter(\.connected)
        let agents = Step(id: "agents", title: "Agents",
                          detail: i.kaiProblem.map { $0 + "." } ?? (connected.isEmpty ? "Kai didn't find a supported agent yet. Kai connects Claude Code, Grok Build and Codex by itself."
                                                    : "Kai connected \(s.agentsLine)."),
                          done: !connected.isEmpty && i.kaiProblem == nil, attention: i.kaiProblem != nil,
                          action: connected.isEmpty ? .agents : nil)
        let f = s.rows.first { $0.id == "files" }!
        let filesDone: Bool = { if case .running(let l) = i.files { return l >= 2 }; return false }()
        let files = Step(id: "files", title: "Files",
                         detail: filesDone ? "On: agents can't open your keys and passwords, even from a script."
                                           : "\(f.value)\(f.value.hasSuffix(".") ? "" : ".") Stops agents opening your keys and passwords.",
                         done: filesDone, attention: f.attention,
                         action: filesDone ? nil : action(i.files, files: true))
        let n = s.rows.first { $0.id == "internet" }!
        let netDone: Bool = { if case .running(let l) = i.internet { return l >= 1 }; return false }()
        let internet = Step(id: "internet", title: "Internet",
                            detail: netDone ? "Recording: Kai lists where agents connect."
                                            : "\(n.value). Kai records where agents connect; it doesn't read traffic.",
                            done: netDone, attention: n.attention,
                            action: netDone ? nil : action(i.internet, files: false))
        return [agents, files, internet]
    }

    static func action(_ w: WallReading, files: Bool) -> Action? {
        switch w {
        case .off, .failed, .running: return files ? .turnOnFiles : .turnOnInternet
        case .needsApproval: return files ? .approveFiles : .approveInternet
        case .needsFullDiskAccess: return .fullDiskAccess
        case .allowFilter, .starting, .notIncluded, .updating, .restartToUpdate, .oldBuild, .limited: return nil
        }
    }
}
