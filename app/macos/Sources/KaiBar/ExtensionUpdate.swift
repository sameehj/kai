// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// preview.5: updating a system extension after Kai.app itself was updated,
// the same rules for Files and Internet. macOS keeps running the old build
// until the app asks (an activation request; macOS then swaps the two), so
// Kai asks once per launch when the bundled build is newer and the person has
// that protection on. It is finished when the running extension reports the
// new build in its own heartbeat, not when macOS says so. A protection the
// person turned off is never touched. Foundation only: the rules are tested
// in tests/app/update_main.swift.
import Foundation

struct ExtensionUpdate: Equatable {
    enum Phase: Equatable { case idle, updating, needsApproval, restart, failed(String) }
    enum Action: Equatable { case none, request, confirmed(from: Int, to: Int) }

    private(set) var phase: Phase = .idle
    private(set) var asked = false          // once per launch
    private var from = 0
    private var since: TimeInterval = 0     // waiting for macOS, then for the heartbeat

    /// macOS said it is done; the new build must report within this time.
    static let confirmWithin: TimeInterval = 60
    /// No answer from macOS at all.
    static let answerWithin: TimeInterval = 180
    static let notConfirmed = "macOS finished, but the new version didn't start"
    static let noAnswer = "macOS didn't answer"

    /// running: the build in the heartbeat; nil = no heartbeat, 0 = running,
    /// but too old to say. bundled: the build in Kai.app, 0 = none.
    /// wanted is asked only when it matters.
    mutating func tick(running: Int?, bundled: Int, wanted: () -> Bool, now: TimeInterval) -> Action {
        if let r = running, bundled > 0, r >= bundled {
            let done = asked && phase != .idle
            phase = .idle
            return done ? .confirmed(from: from, to: r) : .none
        }
        guard asked else {
            guard let r = running, bundled > 0, wanted() else { return .none }
            asked = true; from = r; since = now; phase = .updating
            return .request
        }
        if phase != .idle, !wanted() { phase = .idle; return .none }   // turned off meanwhile
        if phase == .updating, now - since > (answered ? Self.confirmWithin : Self.answerWithin) {
            phase = .failed(answered ? Self.notConfirmed : Self.noAnswer)
        }
        return .none
    }

    private var answered = false

    var active: Bool { asked && phase != .idle }

    // macOS's answers
    mutating func needsApproval() { if active { phase = .needsApproval } }
    mutating func finished(afterRestart: Bool, now: TimeInterval) {
        guard active else { return }
        answered = true; since = now
        phase = afterRestart ? .restart : .updating
    }
    mutating func failed(_ why: String) { if active { phase = .failed(why) } }
}

/// What Kai's records say about an update (never shown as a stop).
enum ExtensionUpdateText {
    static func build(_ n: Int) -> String { n > 0 ? "build \(n)" : "an older build" }
    static func asked(_ name: String, from: Int, to: Int) -> String {
        "Kai was updated: it asked macOS to replace \(name) (\(build(from))) with build \(to)."
    }
    static func approval(_ name: String) -> String { "macOS asked for your approval to update \(name)." }
    static func restart(_ name: String) -> String { "macOS needs a restart to finish updating \(name)." }
    static func failed(_ name: String, _ why: String) -> String { "Updating \(name) didn't finish (\(why)). Kai tries again when it next opens." }
    static func confirmed(_ name: String, from: Int, to: Int) -> String {
        "\(name) is updated: build \(to) is running and says so itself (before: \(build(from)))."
    }
}
