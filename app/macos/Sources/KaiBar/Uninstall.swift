// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// C5 (redesign §5): one measured uninstall, owned by the app. Each step runs
// in order and reports what it found, then the page lists anything left:
//   1. remove the agents' hooks (`kai uninstall all`) and verify the files
//   2. turn the Internet filter off and remove its configuration
//   3. ask macOS to deactivate Kai's network and (preview.2) storage
//      extensions, waiting for each answer ("restart needed" when macOS keeps
//      one until the next restart)
//   4. remove Kai's program and hook launcher behind ONE admin prompt
//   5. turn protection off, remove the login agent, move Kai.app to the Trash
//   6. one result line (and Restart when macOS needs one), then the details
// Kai's history (~/.kai) is the user's data: it is listed, never deleted here.
import AppKit
import Foundation
import SwiftUI
import KaiCore

enum UninstallSteps {
    /// Files the package installs (scripts/release/build-preview-pkg.sh).
    static let packageFiles = [Lifecycle.cliLink, Lifecycle.launcherPath, "/usr/local/libexec/kai-mask", Lifecycle.programDir, "/usr/local/share/kai"]
    /// Left in place on purpose. Claude Code sessions that are already open run
    /// their commands through it; without kai-mask it only starts bash.
    static let shellPath = "/usr/local/libexec/kai-shell"
    static let packageID = "io.github.sameehj.kai.preview"

    /// The hook settings files Kai installs into, and whether each still runs Kai.
    static func hookFilesStillCallingKai() -> [String] {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let codex = ProcessInfo.processInfo.environment["CODEX_HOME"] ?? "\(home)/.codex"
        let files = ["\(home)/.claude/settings.json", "\(home)/.cursor/hooks.json", "\(codex)/hooks.json"]
        return files.filter { f in
            guard let t = try? String(contentsOfFile: f, encoding: .utf8) else { return false }
            return t.contains("kai-hook") || t.contains(" hook claude") || t.contains(" hook cursor")
                || t.contains(" hook codex")
        }
    }

    /// What `systemextensionsctl list` says about Kai's extensions, one line each.
    static func extensionLines() -> [String] {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/systemextensionsctl")
        p.arguments = ["list"]
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return [] }
        p.waitUntilExit()
        let text = String(data: out.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        return text.split(separator: "\n").map(String.init).filter { $0.contains("io.github.sameehj.kai") }
    }

    /// One shell command (run as root) that removes the package's files and its receipt.
    static var removeCommand: String {
        let rm = packageFiles.map { "/bin/rm -rf " + Lifecycle.shellQuote($0) }.joined(separator: " ; ")
        return rm + " ; /usr/sbin/pkgutil --forget " + packageID + " >/dev/null 2>&1 ; true"
    }
}

@MainActor
final class UninstallModel: ObservableObject {
    @Published var lines: [(ok: Bool, text: String)] = []
    @Published var leftovers: [String] = []
    @Published var running = false
    @Published var finished = false
    /// preview.2: the one result the page leads with.
    @Published var result = ""
    @Published var resultOK = false
    @Published var restartNeeded = false

    private func say(_ ok: Bool, _ t: String) { lines.append((ok, t)) }

    func run(wall: NetworkWall, storage: StorageWall) async {
        running = true
        lines = []
        leftovers = []
        // A development copy must never take the installed Kai apart (Dec 24).
        guard KaiInstance.isRelease else {
            say(false, "This is a development copy of Kai. Nothing was removed. To uninstall, open Kai from Applications.")
            result = "Nothing was removed"
            resultOK = false
            running = false
            finished = true
            return
        }
        // 1. hooks. Claude Code's shell prefix goes first, before any file, so
        // Claude Code never points at a kai-shell that's gone (2.0).
        if kai_envmask_settings_remove() != 0 {
            say(false, "Claude Code's settings still run commands through Kai's kai-shell (CLAUDE_CODE_SHELL_PREFIX).")
        }
        let r = await KaiCLI.run(["uninstall", "all"])
        let still = UninstallSteps.hookFilesStillCallingKai()
        if still.isEmpty {
            say(true, "Agents' hooks removed and checked: no hook settings file runs Kai.")
        } else {
            say(false, "Hooks still run Kai in: " + still.joined(separator: ", ")
                + (r.ok ? "" : " (kai uninstall said: \(r.message))"))
        }
        // 2 + 3. Internet filter and network extension
        let netLines: [String] = await withCheckedContinuation { cont in
            wall.removeForUninstall { cont.resume(returning: $0) }
        }
        for l in netLines {
            let bad = l.contains("not removed") || l.contains("couldn't") || l.contains("failed") || l.contains("still listed")
            say(!bad, l)
        }
        // 3b. the storage (Files) extension, waiting for macOS's answer
        if StorageWall.included || UninstallSteps.extensionLines().contains(where: { $0.contains(StorageWall.extensionID) }) {
            let (line, ok): (String, Bool) = await withCheckedContinuation { cont in
                storage.removeForUninstall { l, ok in cont.resume(returning: (l, ok)) }
            }
            say(ok, line)
        }
        // 4. program and launcher, one admin prompt
        let present = UninstallSteps.packageFiles.filter { Lifecycle.exists($0) }
        if present.isEmpty {
            say(true, "Kai's program and hook launcher: already gone.")
        } else {
            let a = Lifecycle.runAsAdmin(UninstallSteps.removeCommand,
                                         prompt: "Kai wants to remove its program and hook launcher from this Mac.")
            say(a.ok, a.ok ? "Removed " + present.joined(separator: ", ") + "."
                          : "Kai's program and launcher weren't removed: \(a.message).")
        }
        if Lifecycle.exists(UninstallSteps.shellPath) {
            say(true, "Kept one small script, \(UninstallSteps.shellPath), so Claude Code sessions that are open now keep working. "
                + "It does nothing else. You can delete it after you close them.")
        }
        // L4: nothing keeps enforcing. Kai is Off (the storage extension, the
        // network filter and the hooks allow everything and record nothing,
        // even while macOS still lists an extension), and the LaunchAgent that
        // reopens Kai is removed so quitting doesn't bring it back.
        _ = KaiApprovalKey.ensure()
        let offOK = kai_state_off_write(1) == 0
        say(offOK, offOK ? "Protection is off: Kai's extensions allow everything until macOS removes them."
                         : "Kai couldn't record that protection is off. Quit Kai with Quit and Turn Off.")
        do {
            try await AppLifecycle.service.unregister()
            say(true, "Login agent removed: Kai won't reopen by itself.")
        } catch {
            let gone = AppLifecycle.service.status == .notRegistered || AppLifecycle.service.status == .notFound
            say(gone, gone ? "Login agent: none was set up." : "Login agent wasn't removed (\(error.localizedDescription)).")
        }
        AppLifecycle.quitApproved = offOK
        // Kai.app to the Trash (the extensions are already deactivated; the
        // running app keeps working until it quits).
        let appURL = Bundle.main.bundleURL
        if appURL.path.hasSuffix(".app") {
            let trashed: Bool = await withCheckedContinuation { cont in
                NSWorkspace.shared.recycle([appURL]) { moved, err in cont.resume(returning: err == nil && !moved.isEmpty) }
            }
            say(trashed, trashed ? "Kai.app moved to the Trash." : "Kai.app wasn't moved to the Trash: move it yourself.")
        }
        // 5. leftovers
        var left: [String] = []
        for f in UninstallSteps.packageFiles where Lifecycle.exists(f) { left.append("\(f) is still there.") }
        for f in UninstallSteps.hookFilesStillCallingKai() { left.append("\(f) still runs Kai's hook.") }
        let ext = UninstallSteps.extensionLines()
        restartNeeded = ext.contains(where: { $0.contains("waiting to uninstall") })
            || lines.contains(where: { $0.text.contains("Restart needed") })
        let listed = ext.filter { !$0.contains("waiting to uninstall") && !$0.contains("terminated") }
        if !listed.isEmpty {
            left.append("macOS still lists Kai's extension: " + listed.joined(separator: "; "))
        }
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        if FileManager.default.fileExists(atPath: "\(home)/.kai") {
            left.append("Your Kai history and settings are kept in ~/.kai. Delete that folder yourself if you don't want them.")
        }
        if !lines.contains(where: { $0.text == "Kai.app moved to the Trash." }) {
            left.append("Last step: quit Kai and move Kai.app to the Trash.")
        }
        leftovers = left
        // One result: everything done, or the first thing that wasn't.
        if let bad = lines.first(where: { !$0.ok }) {
            resultOK = false
            result = "Kai isn't fully uninstalled: " + bad.text
        } else {
            resultOK = true
            result = restartNeeded ? "Kai is uninstalled. Restart your Mac to finish removing its extensions."
                                   : "Kai is uninstalled. Quit Kai to finish."
        }
        running = false
        finished = true
    }

    /// Restart the Mac (macOS asks to confirm, as from the Apple menu).
    func restart() {
        var err: NSDictionary?
        NSAppleScript(source: "tell application \"loginwindow\" to «event aevtrrst»")?.executeAndReturnError(&err)
    }
}

struct UninstallPage: View {
    @EnvironmentObject var wall: NetworkWall
    @EnvironmentObject var storage: StorageWall
    @StateObject private var model = UninstallModel()
    @State private var confirm = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 14) {
                Image(systemName: "trash").font(.system(size: 22)).foregroundStyle(Theme.coral)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Uninstall Kai").font(Theme.display(24))
                    Text("Removes Kai from your agents and from this Mac, checks each step, and lists anything left.")
                        .font(.system(size: 13)).foregroundStyle(Theme.muted)
                }
            }
            Card {
                VStack(alignment: .leading, spacing: 6) {
                    Text("What happens").font(.system(size: 13, weight: .semibold))
                    ForEach(["1. Remove Kai's hooks from Claude Code, Grok Build and Codex, then check the files.",
                             "2. Turn the Internet filter off and remove its configuration.",
                             "3. Ask macOS to remove Kai's Internet and Files extensions, and wait for each answer.",
                             "4. Remove Kai's program and hook launcher (one admin prompt).",
                             "5. Turn protection off, remove the login agent and move Kai.app to the Trash.",
                             "6. Show one result, and Restart if macOS needs it."], id: \.self) {
                        Text($0).font(.system(size: 12)).foregroundStyle(Theme.soft)
                    }
                    Text("After this, Kai checks nothing. Your agents keep working.")
                        .font(.system(size: 12)).foregroundStyle(Theme.muted).padding(.top, 4)
                }
            }
            if !model.finished {
                if confirm {
                    HStack(spacing: 8) {
                        Button(model.running ? "Uninstalling…" : "Yes, uninstall Kai") {
                            Task { await model.run(wall: wall, storage: storage) }
                        }
                        .buttonStyle(WhiteButtonStyle()).disabled(model.running)
                        Button("Cancel") { confirm = false }.buttonStyle(GhostButtonStyle()).disabled(model.running)
                    }
                } else {
                    Button("Uninstall Kai…") { confirm = true }.buttonStyle(GhostButtonStyle())
                }
            }
            if model.finished {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Image(systemName: model.resultOK ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                        .foregroundStyle(model.resultOK ? Theme.lime : Theme.amber)
                    Text(model.result).font(.system(size: 14, weight: .semibold))
                        .fixedSize(horizontal: false, vertical: true)
                }
                HStack(spacing: 8) {
                    if model.restartNeeded {
                        Button("Restart now") { model.restart() }.buttonStyle(WhiteButtonStyle())
                    }
                    Button("Quit Kai") { NSApp.terminate(nil) }.buttonStyle(GhostButtonStyle())
                }
            }
            if !model.lines.isEmpty {
                Card {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(Array(model.lines.enumerated()), id: \.offset) { _, l in
                            HStack(alignment: .firstTextBaseline, spacing: 6) {
                                Image(systemName: l.ok ? "checkmark.circle" : "exclamationmark.triangle")
                                    .foregroundStyle(l.ok ? Theme.lime : Theme.amber)
                                Text(l.text).font(.system(size: 12)).fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    }
                }
            }
            if model.finished {
                Card {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Left on this Mac").font(.system(size: 13, weight: .semibold))
                        ForEach(model.leftovers, id: \.self) {
                            Text("• " + $0).font(.system(size: 12)).foregroundStyle(Theme.soft)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
            }
        }
    }
}
