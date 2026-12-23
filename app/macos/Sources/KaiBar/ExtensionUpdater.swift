// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// preview.5: runs ExtensionUpdate's rules for one extension: reads the running
// build from its verified heartbeat and the bundled one by its identifier,
// asks macOS once, and records each step (kai log show). It never asks macOS
// to deactivate anything: macOS swaps the builds itself.
import Foundation
import SystemExtensions
import KaiCore

@MainActor
final class ExtensionUpdater {
    let id: String, wall: String, name: String
    private(set) var update = ExtensionUpdate() { didSet { if update != oldValue { changed() } } }
    private let wanted: () -> Bool
    private let changed: () -> Void
    private weak var delegate: OSSystemExtensionRequestDelegate?
    private var request: OSSystemExtensionRequest?
    private var timer: Timer?

    /// wanted: the person has this protection on, right now.
    init(id: String, wall: String, name: String, wanted: @escaping () -> Bool, changed: @escaping () -> Void) {
        self.id = id; self.wall = wall; self.name = name; self.wanted = wanted; self.changed = changed
    }

    static func bundled(_ id: String) -> Int { Int(kai_bundled_extension_build(Bundle.main.bundlePath, id)) }

    /// Only the installed, release-signed Kai.app updates extensions.
    func start(delegate: OSSystemExtensionRequestDelegate) {
        guard timer == nil, Snapshot.requestedDir == nil, Bundle.main.bundlePath == "/Applications/Kai.app", KaiInstance.isRelease else { return }
        self.delegate = delegate
        timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in self?.tick() }   // not at once: a copy that hands over to launchd quits first
        }
    }

    private func tick() {
        let r = kai_wall_running_build(wall)
        var u = update
        let act = u.tick(running: r < 0 ? nil : Int(r), bundled: Self.bundled(id), wanted: wanted,
                         now: Date().timeIntervalSince1970)
        let failedNow = u.phase != update.phase ? failure(u) : nil
        update = u
        switch act {
        case .request:
            note(ExtensionUpdateText.asked(name, from: Int(r), to: Self.bundled(id)))
            let q = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: id, queue: .main)
            q.delegate = delegate
            request = q
            OSSystemExtensionManager.shared.submitRequest(q)
        case .confirmed(let from, let to): note(ExtensionUpdateText.confirmed(name, from: from, to: to))
        case .none: if let why = failedNow { note(ExtensionUpdateText.failed(name, why)) }
        }
    }

    private func failure(_ u: ExtensionUpdate) -> String? { if case .failed(let w) = u.phase { return w }; return nil }
    private func note(_ s: String) { _ = kai_audit("kai", "lifecycle", "note", "extension_update", s) }

    // macOS's answers. Each returns whether the answer was this update's.
    func isMine(_ q: OSSystemExtensionRequest) -> Bool { request === q }

    func needsApproval() {
        update.needsApproval()
        if update.phase == .needsApproval { note(ExtensionUpdateText.approval(name)) }
    }
    func finished(_ result: OSSystemExtensionRequest.Result) {
        update.finished(afterRestart: result == .willCompleteAfterReboot, now: Date().timeIntervalSince1970)
        if update.phase == .restart { note(ExtensionUpdateText.restart(name)) }
    }
    func failed(_ why: String) {
        update.failed(why)
        if let w = failure(update) { note(ExtensionUpdateText.failed(name, w)) }
    }
}
