// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// L3/L4: one Kai, one state; if Kai is on, its app is in the menu bar.
//
//   Kai opens (also at login)        On (the Off marker is cleared)
//   Pause for 15 minutes             every part pauses and resumes together
//   Quit Kai                         sheet; "Quit and Turn Off" needs owner
//                                    authentication, writes the signed Off
//                                    marker and exits 0 (launchd doesn't reopen it)
//   crash, SIGKILL, SIGTERM          stays On; launchd reopens the app (KeepAlive,
//                                    SuccessfulExit = false)
//   logout, restart, shutdown        not a Quit: no sheet, state unchanged
//   an update                        not a Quit: postinstall restarts the job
//
// The app runs as a bundled LaunchAgent (SMAppService.agent), not the old
// main-app login item. Opened from Finder while that agent is enabled, the
// copy hands off to launchd (kickstart) so the running Kai is always the one
// launchd watches.
import AppKit
import Foundation
import ServiceManagement
import KaiCore

enum AppLifecycle {
    static let agentLabel = "io.github.sameehj.kai.agent"
    static let agentPlist = "io.github.sameehj.kai.agent.plist"
    static var service: SMAppService { SMAppService.agent(plistName: agentPlist) }

    /// Running as the LaunchAgent job (launchd sets XPC_SERVICE_NAME to the label).
    static var underLaunchd: Bool { ProcessInfo.processInfo.environment["XPC_SERVICE_NAME"] == agentLabel }

    /// The person chose Quit and Turn Off (authenticated): let terminate through.
    static var quitApproved = false
    /// macOS is logging out, restarting or shutting down: never a Quit.
    static var systemEnding = false

    // MARK: launch

    /// Opened outside launchd while the agent is enabled: start the agent's job
    /// and let it be the one Kai. true = this copy should exit now.
    static func handOffToLaunchd() -> Bool {
        guard KaiInstance.isRelease, !underLaunchd, service.status == .enabled else { return false }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        p.arguments = ["kickstart", "gui/\(getuid())/\(agentLabel)"]
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        do { try p.run() } catch { return false }
        p.waitUntilExit()
        return p.terminationStatus == 0   // the job isn't loaded (e.g. right after an update): keep running here
    }

    /// 2.0 ".env: use, not see": Claude Code runs its commands through Kai's
    /// kai-shell (CLAUDE_CODE_SHELL_PREFIX in ~/.claude/settings.json, with the
    /// existing backup and merge). A prefix the user already set is kept:
    /// .env stays blocked and Repair says why (envMaskNote).
    static var envMaskNote: String? = nil
    static func setUpEnvMasking() {
        let rc = kai_envmask_settings_install()
        switch rc {
        case 0: envMaskNote = nil
        case 2:
            envMaskNote = "Claude Code already runs its commands through another program (CLAUDE_CODE_SHELL_PREFIX), "
                + "so Kai can't hide .env values there and keeps .env blocked. Remove that setting to let Claude Code use .env."
            _ = kai_audit("kai", "envmask", "note", "shell_prefix_kept", "Claude Code has another shell prefix: .env stays blocked.")
        case -3:
            envMaskNote = "Part of Kai is missing, so .env stays blocked. Claude Code's commands work normally. Reinstall Kai to fix it."
            _ = kai_audit("kai", "envmask", "note", "shell_prefix_removed", "kai-shell was missing: Kai took its setting out of Claude Code.")
        case -2: envMaskNote = nil   // kai-shell isn't installed (an older package): .env stays blocked
        default:
            envMaskNote = "Kai couldn't add its shell setting to Claude Code's settings, so .env stays blocked."
        }
    }

    /// Kai opened: state On, heartbeat running, login item migrated.
    static func didLaunch() {
        if kai_state_off() != 0 {
            _ = kai_state_off_write(0)
            _ = kai_audit("kai", "lifecycle", "note", "state_on", "Kai opened: protection is on again.")
        }
        startHeartbeat()
        migrateLoginItem()
        setUpEnvMasking()
        let ws = NSWorkspace.shared.notificationCenter
        ws.addObserver(forName: NSWorkspace.willPowerOffNotification, object: nil, queue: .main) { _ in
            systemEnding = true
        }
        // SIGTERM (kill, killall, Activity Monitor's Quit is a Quit event, not
        // this): exit non-zero so launchd reopens Kai. Protection never drops.
        signal(SIGTERM, SIG_IGN)
        let src = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
        src.setEventHandler {
            if systemEnding { exit(0) }
            exit(75)   // EX_TEMPFAIL: not a successful exit, so KeepAlive restarts the app
        }
        src.resume()
        sigtermSource = src
    }
    private static var sigtermSource: DispatchSourceSignal?
    private static var heartbeat: Timer?

    static func startHeartbeat() {
        _ = kai_app_heartbeat_write(Int64(Date().timeIntervalSince1970))
        heartbeat?.invalidate()
        heartbeat = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { _ in
            _ = kai_app_heartbeat_write(Int64(Date().timeIntervalSince1970))
        }
    }

    /// Upgrade from the main-app login item: one launcher, never both. Fresh
    /// installs open at login (the Quit sheet promises it). A person who turned
    /// Kai off in Login Items (requiresApproval) is left alone; Repair says so.
    static func migrateLoginItem() {
        guard KaiInstance.isRelease else { return }
        let d = UserDefaults.standard
        let decided = d.bool(forKey: "agentLoginDecided")
        if SMAppService.mainApp.status == .enabled {
            try? SMAppService.mainApp.unregister()
            try? service.register()
        } else if !decided && service.status == .notRegistered {
            try? service.register()
        }
        d.set(true, forKey: "agentLoginDecided")
    }

    /// "Open at login" for Settings: the LaunchAgent.
    static var openAtLogin: Bool { service.status == .enabled }
    static func setOpenAtLogin(_ on: Bool) throws {
        if on { try service.register() } else { try service.unregister() }
        UserDefaults.standard.set(true, forKey: "agentLoginDecided")
    }
    /// The person switched Kai off in System Settings → Login Items.
    static var disabledInLoginItems: Bool { service.status == .requiresApproval }

    // MARK: quit

    /// Is this terminate request macOS ending the session (logout, restart, shutdown)?
    static func terminationIsSystem() -> Bool {
        if systemEnding { return true }
        guard let ev = NSAppleEventManager.shared().currentAppleEvent,
              let reason = ev.attributeDescriptor(forKeyword: AEKeyword(kAEQuitReason))?.enumCodeValue else { return false }
        let system: [OSType] = [OSType(kAELogOut), OSType(kAEReallyLogOut), OSType(kAEShowRestartDialog),
                                OSType(kAERestart), OSType(kAEShowShutdownDialog), OSType(kAEShutDown)]
        return system.contains(reason)
    }

    /// The Quit sheet. Pause is the default; Quit and Turn Off needs the owner.
    @MainActor static func confirmQuit() {
        NSApp.activate(ignoringOtherApps: true)
        let a = NSAlert()
        a.messageText = QuitSheetText.title
        a.informativeText = QuitSheetText.body
        a.alertStyle = .warning
        a.addButton(withTitle: QuitSheetText.pause)     // default (Return)
        a.addButton(withTitle: QuitSheetText.quit)
        a.addButton(withTitle: QuitSheetText.cancel)    // Escape
        a.buttons.last?.keyEquivalent = "\u{1b}"
        switch a.runModal() {
        case .alertFirstButtonReturn:
            GrantManager.shared.pauseAll(minutes: 15)
        case .alertSecondButtonReturn:
            Task { @MainActor in await quitAndTurnOff() }
        default:
            break
        }
    }

    @MainActor static func quitAndTurnOff() async {
        guard await OwnerAuth.shared.confirm(QuitSheetText.authReason, everyTime: true) else { return }
        _ = KaiApprovalKey.ensure()      // Off is signed with the approval key
        guard kai_state_off_write(1) == 0 else {
            let e = NSAlert()
            e.messageText = QuitSheetText.offFailed
            e.runModal()
            return
        }
        _ = kai_audit("kai", "lifecycle", "note", "state_off",
                      "You quit Kai and turned protection off. Kai checks nothing until you open it again.")
        quitApproved = true
        NSApp.terminate(nil)
    }
}

/// The menu-bar icon's glance at both extensions' heartbeats: an old build is
/// running, the safety valve limited Files, or Full Disk Access is missing.
/// Read at most every 5 s.
enum StorageValveGlance {
    private static var at = Date.distantPast
    private static var cached = false
    static var needsAttention: Bool {
        if Date().timeIntervalSince(at) < 5 { return cached }
        at = Date()
        cached = ["storage", "network"].contains { w in
            let t = kai_wall_truth(w)
            return t != Int32(KAI_WALL_TRUE_OK) && t != Int32(KAI_WALL_TRUE_NONE)
        }
        return cached
    }
}
