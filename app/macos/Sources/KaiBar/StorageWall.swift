// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// Turns Kai's storage system extension (Endpoint Security) on and off, the
// same way NetworkWall does for the network extension: ask macOS to activate
// it, the user approves once in System Settings, and from then on the OS keeps
// it running. The extension reads the policy itself and decides via the C
// engine; this class only activates/deactivates and reports state.
//
// The extension is present only in a storage build (make try-app-storage).
// In a normal build activation fails with "extension not found", which we
// surface rather than pretend the control works.
import AppKit
import Foundation
import SystemExtensions
import KaiCore

@MainActor
final class StorageWall: NSObject, ObservableObject {
    /// B3: the state word Settings shows, from macOS's answer and the
    /// measured heartbeat.
    var stateWord: String {
        let os: Int32
        switch state {
        case .needsApproval: os = Int32(KAI_WALL_OS_NOT_INSTALLED)
        case .off: os = Int32(KAI_WALL_OS_OFF)
        case .checking, .activating: os = Int32(KAI_WALL_OS_STARTING)
        case .failed: os = Int32(KAI_WALL_OS_FAILED)
        case .on: os = Int32(KAI_WALL_OS_ON)
        }
        let truth = kai_wall_truth("storage")
        if state == .on, truth == Int32(KAI_WALL_TRUE_OLD) { return "old version" }
        if state == .on, truth == Int32(KAI_WALL_TRUE_LIMITED) { return "limited" }
        return String(cString: kai_wall_state_word(os, kai_wall_observed_level("storage")))
    }

    enum State: Equatable {
        case checking, off, activating, needsApproval, on, failed(String)
    }

    static let extensionID = "io.github.sameehj.kai.storage"
    /// Batch 2: editions without Files don't carry its extension; they show a
    /// greyed row ("Files: not included in this release"), never a toggle.
    static var included: Bool {
        FileManager.default.fileExists(atPath: Bundle.main.bundlePath
            + "/Contents/Library/SystemExtensions/\(extensionID).systemextension")
    }
    @Published private(set) var state: State = .off
    private var turningOff = false

    var isOn: Bool { state == .on }

    /// From the extension's own heartbeat: Kai limited itself, and until when.
    static func limitedText() -> String {
        func field(_ k: String) -> String {
            var b = [CChar](repeating: 0, count: 64)
            return kai_heartbeat_field("storage", k, &b, b.count) == 1 ? String(cString: b) : ""
        }
        return StorageReadiness.limitedText(valve: field("valve.mode"), until: Double(field("valve.degraded_until")) ?? 0)
    }

    var summary: String {
        switch state {
        case .checking: return "Checking…"
        case .off: return "Off"
        case .activating: return "Turning on…"
        case .needsApproval: return "Approve Kai in System Settings → Privacy & Security"
        case .on:
            switch kai_wall_truth("storage") {
            case Int32(KAI_WALL_TRUE_OK): return "On: Kai checks which files agents open"
            case Int32(KAI_WALL_TRUE_OLD): return "An old version is running"
            case Int32(KAI_WALL_TRUE_LIMITED): return Self.limitedText()
            case Int32(KAI_WALL_TRUE_NO_ACCESS): return "Needs Full Disk Access"
            default: return "Not running"
            }
        case .failed(let m): return m
        }
    }

    /// The person's own Off, kept across launches: an update never undoes it.
    private static let turnedOffKey = "kaiFilesTurnedOff"
    private lazy var updater = ExtensionUpdater(
        id: Self.extensionID, wall: "storage", name: "Files",
        wanted: { Self.isWanted() }, changed: { [weak self] in self?.objectWillChange.send() })
    var update: ExtensionUpdate { updater.update }

    /// Files is on: not switched off here, not off in the policy, Kai not Off.
    private static func isWanted() -> Bool {
        if UserDefaults.standard.bool(forKey: turnedOffKey) || kai_state_off() != 0 { return false }
        guard let p = kai_policy_load(nil, nil, 0) else { return false }
        defer { kai_policy_free(p) }
        return kai_policy_storage_mode(p) != KAI_STORAGE_OFF
    }

    override init() {
        super.init()
        start()
    }

    /// At launch: finish an update macOS hasn't made yet, and learn from the
    /// heartbeat what is running.
    func start() {
        #if DEBUG
        if ScreenshotFixture.active { return }
        #endif
        guard Self.included, watch == nil else { return }
        updater.start(delegate: self)
        watch = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in self?.refreshRuntime() }
        }
        refreshRuntime()
    }
    private var watch: Timer?
    /// After the person turned Files on: open Full Disk Access once, only if
    /// the new extension reports that it's missing.
    private var checkAccessUntil = Date.distantPast

    func turnOn() {
        guard Bundle.main.bundlePath.hasPrefix("/Applications/") else {
            state = .failed("Move Kai.app to /Applications first")
            return
        }
        turningOff = false
        UserDefaults.standard.set(false, forKey: Self.turnedOffKey)
        state = .activating
        submit(activate: true)
    }

    func turnOff() {
        turningOff = true
        UserDefaults.standard.set(true, forKey: Self.turnedOffKey)
        submit(activate: false)
    }

    /// preview.2 uninstall: ask macOS to deactivate the storage extension and
    /// report the result in one line (removed / restart needed / not
    /// installed / still listed).
    private var uninstallDone: (@MainActor (String, Bool) -> Void)?
    func removeForUninstall(_ done: @escaping @MainActor (_ line: String, _ ok: Bool) -> Void) {
        uninstallDone = done
        turningOff = true
        submit(activate: false)
    }

    // MARK: making the two required approvals one-click

    /// The extension can't check files until the person grants Full Disk
    /// Access. It says so in its heartbeat ("es": "not_permitted").
    @Published private(set) var needsFullDiskAccess = false

    func refreshRuntime() {
        let truth = kai_wall_truth("storage")
        let missing = truth == Int32(KAI_WALL_TRUE_NO_ACCESS)
        if needsFullDiskAccess != missing { needsFullDiskAccess = missing }
        // Running since before this launch: that's On, whatever we asked macOS.
        if truth != Int32(KAI_WALL_TRUE_NONE), state == .off, !UserDefaults.standard.bool(forKey: Self.turnedOffKey) { state = .on }
        if checkAccessUntil > Date(), truth != Int32(KAI_WALL_TRUE_NONE) {
            if missing { checkAccessUntil = .distantPast; openFullDiskAccessSettings() }
            else if truth != Int32(KAI_WALL_TRUE_OLD) { checkAccessUntil = .distantPast }
        }
    }

    /// Open System Settings straight to the Full Disk Access list.
    func openFullDiskAccessSettings() {
        if let u = URL(string: "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_AllFiles") {
            NSWorkspace.shared.open(u)
        }
    }

    /// Open the system-extension approval pane (Login Items & Extensions / Privacy & Security).
    func openExtensionApprovalSettings() {
        if let u = URL(string: "x-apple.systempreferences:com.apple.ExtensionsPreferences") {
            NSWorkspace.shared.open(u)
        }
    }

    private func submit(activate: Bool) {
        let req = activate
            ? OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: Self.extensionID, queue: .main)
            : OSSystemExtensionRequest.deactivationRequest(forExtensionWithIdentifier: Self.extensionID, queue: .main)
        req.delegate = self
        OSSystemExtensionManager.shared.submitRequest(req)
    }
}

extension StorageWall: OSSystemExtensionRequestDelegate {
    nonisolated func request(_ request: OSSystemExtensionRequest,
                             actionForReplacingExtension existing: OSSystemExtensionProperties,
                             withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }

    nonisolated func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        Task { @MainActor in
            if self.updater.isMine(request) { self.updater.needsApproval(); return }   // a Fix button, no window
            self.state = .needsApproval
            // Open the approval pane for them, like macOS's own "Open Settings".
            self.openExtensionApprovalSettings()
        }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest,
                             didFinishWithResult result: OSSystemExtensionRequest.Result) {
        Task { @MainActor in
            if let d = self.uninstallDone {
                self.uninstallDone = nil
                self.state = .off
                d(result == .willCompleteAfterReboot ? "Files extension: Restart needed to finish removing it."
                                                     : "Files extension: removed.", true)
                return
            }
            if self.updater.isMine(request) { self.updater.finished(result); return }
            self.state = self.turningOff ? .off : .on
            // It also needs Full Disk Access: its first heartbeats say whether
            // it has it (a reinstalled or updated Kai usually does).
            if !self.turningOff { self.checkAccessUntil = Date().addingTimeInterval(30) }
        }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        Task { @MainActor in
            // Code 4 = extension not found (a non-storage build); say so plainly.
            let ns = error as NSError
            if self.updater.isMine(request) { self.updater.failed(NetworkWall.plain(error)); return }
            if let d = self.uninstallDone {
                self.uninstallDone = nil
                let gone = ns.domain == OSSystemExtensionErrorDomain && ns.code == 4
                d(gone ? "Files extension: not installed." : "Files extension: still listed (\(ns.localizedDescription)).", gone)
                return
            }
            if ns.domain == OSSystemExtensionErrorDomain && ns.code == 4 {
                self.state = .failed("This Kai build has no Files protection (use make try-app-storage)")
            } else {
                self.state = self.turningOff ? .off : .failed(ns.localizedDescription)
            }
        }
    }
}
