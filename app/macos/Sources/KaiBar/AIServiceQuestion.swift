// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// preview.3 (recognise every agent, behaviour): a program Kai doesn't know
// talked to an AI service or a local model port (the network extension
// records its name and path once, rule "ai_service_program"). Kai asks once
// per program, ever: "<App> talks to an AI service. Is it an AI agent?"
// Protect it adds it as an agent (kai policy add agent <name> exe <path>);
// Not an agent remembers the answer. Answers live in Kai's registry
// (answered-programs.json), read by Settings → Agents.
import Foundation
import SwiftUI
import KaiCore

struct AnsweredRecord: Codable, Equatable {
    var path: String
    var name: String
    var answer: String      // "agent" | "not-agent"
    var ts: Int
}

enum AIServiceQuestion {
    static var answersPath: String { String(cString: kai_home()) + "/registry/answered-programs.json" }

    static func answers() -> [AnsweredRecord] {
        guard let d = FileManager.default.contents(atPath: answersPath),
              let a = try? JSONDecoder().decode([AnsweredRecord].self, from: d) else { return [] }
        return a
    }

    /// The program's name from its path: the app bundle's name, else the file's.
    static func name(of exe: String) -> String {
        if let r = exe.range(of: ".app/") {
            return ((String(exe[..<r.lowerBound])) as NSString).lastPathComponent
        }
        return (exe as NSString).lastPathComponent
    }

    /// The rule name `kai policy add agent` gets: lowercase letters, digits, '-'.
    static func agentName(of exe: String) -> String {
        let n = name(of: exe).lowercased().map { ($0.isLetter || $0.isNumber) ? $0 : "-" }
        let s = String(n).trimmingCharacters(in: CharacterSet(charactersIn: "-"))
        return s.isEmpty ? "agent" : String(s.prefix(40))
    }

    /// Programs to ask about, newest first: recorded, not answered, one each.
    static func pending(_ events: [AuditEvent], answered: [AnsweredRecord]) -> [String] {
        let done = Set(answered.map(\.path))
        var seen = Set<String>(), out: [String] = []
        for e in events.reversed() where e.source == "network" && e.rule == "ai_service_program" {
            guard let exe = e.target, !exe.isEmpty, !done.contains(exe), !seen.contains(exe) else { continue }
            seen.insert(exe); out.append(exe)
        }
        return out
    }

    static func question(_ exe: String) -> String { "\(name(of: exe)) talks to an AI service. Is it an AI agent?" }

    /// Record the answer (once per program, ever).
    static func remember(_ exe: String, answer: String) {
        var a = answers().filter { $0.path != exe }
        a.append(AnsweredRecord(path: exe, name: name(of: exe), answer: answer, ts: Int(Date().timeIntervalSince1970)))
        if let d = try? JSONEncoder().encode(a) {
            let dir = (answersPath as NSString).deletingLastPathComponent
            try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true,
                                                     attributes: [.posixPermissions: 0o700])
            FileManager.default.createFile(atPath: answersPath, contents: d, attributes: [.posixPermissions: 0o600])
        }
    }

    /// Protect it: add the program as an agent (adds protection; asks nothing more).
    static func protect(_ exe: String) async -> Bool {
        let r = await KaiCLI.run(["policy", "add", "agent", agentName(of: exe), "exe", exe])
        if r.code == 0 { remember(exe, answer: "agent") }
        return r.code == 0
    }
}

/// 2.0.1: a model server (llama.cpp, Ollama) that may run commands on this Mac.
/// Kai already treats it as an agent; the card says so once per program.
enum ModelServerNotice {
    static func productName(_ exe: String) -> String {
        AIServiceQuestion.name(of: exe).lowercased().hasPrefix("ollama") ? "Ollama" : "llama.cpp"
    }
    static func text(_ exe: String) -> String {
        "\(productName(exe)) can run commands on this Mac. Kai is protecting your keys from it."
    }
    static func pending(_ running: [String], answered: [AnsweredRecord]) -> String? {
        let done = Set(answered.map(\.path))
        return running.first { !done.contains($0) }
    }
    /// Reads the process list: call it off the main thread.
    static func running() -> [String] {
        guard let p = kai_policy_load(nil, nil, 0) else { return [] }
        defer { kai_policy_free(p) }
        let rows = 8, size = 1024
        var buf = [CChar](repeating: 0, count: rows * size)
        let n = Int(kai_model_servers_running(p, &buf, Int32(rows)))
        return buf.withUnsafeBufferPointer { b in (0..<n).map { String(cString: b.baseAddress! + $0 * size) } }
    }
}

struct ModelServerCard: View {
    let exe: String
    let notAgent: () async -> Bool
    let done: () -> Void
    @State private var busy = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(ModelServerNotice.text(exe)).font(.system(size: 13, weight: .semibold))
                .fixedSize(horizontal: false, vertical: true)
            Text(exe).font(.system(size: 11)).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle).help(exe)
            HStack(spacing: 8) {
                Button("OK") { AIServiceQuestion.remember(exe, answer: "agent"); done() }.disabled(busy)
                Button("Not an agent") {
                    busy = true
                    Task {
                        if await notAgent() { AIServiceQuestion.remember(exe, answer: "not-agent") }
                        busy = false; done()
                    }
                }.disabled(busy)
            }
        }
        .padding(10)
    }
}

/// The card: one sentence, two buttons.
struct AIServiceQuestionCard: View {
    let exe: String
    let done: () -> Void
    @State private var busy = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(AIServiceQuestion.question(exe)).font(.system(size: 13, weight: .semibold))
                .fixedSize(horizontal: false, vertical: true)
            Text(exe).font(.system(size: 11)).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
            HStack(spacing: 8) {
                Button("Protect it") {
                    busy = true
                    Task { _ = await AIServiceQuestion.protect(exe); busy = false; done() }
                }.disabled(busy)
                Button("Not an agent") { AIServiceQuestion.remember(exe, answer: "not-agent"); done() }.disabled(busy)
            }
        }
        .padding(10)
    }
}
