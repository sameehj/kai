// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// 2.0.1: the one look for login tools after the update. It only reads: which
// tools are here, whether there is a login for them, and who signed them.
// Foundation, Security and KaiCore only (tests/app/scan_main.swift).
import Foundation
import KaiCore
import Security

/// The login tools on this Mac that need the owner's word: right name, in a
/// folder for programs, a login they'd use, and no signature Kai knows.
struct ToolScan {
    let home: String

    private var folders: [String] {
        var f = ["/opt/homebrew/bin", "/usr/local/bin", "/opt/local/bin"]
            + ["homebrew/bin", ".homebrew/bin", ".local/bin", ".cargo/bin", ".fly/bin", ".bun/bin", ".npm-global/bin", "google-cloud-sdk/bin"]
                .map { home + "/" + $0 }
        for (d, tail) in [(home + "/.nvm/versions/node", "/bin"), ("/Library/Frameworks/Python.framework/Versions", "/bin")] {
            f += ((try? FileManager.default.contentsOfDirectory(atPath: d)) ?? []).sorted().map { d + "/" + $0 + tail }
        }
        return f
    }

    func tools() -> [ToolCopy] {
        var out: [ToolCopy] = [], seen = Set<String>()
        for d in folders {
            for n in ((try? FileManager.default.contentsOfDirectory(atPath: d)) ?? []).sorted() {
                guard let c = tool(d + "/" + n, n), seen.insert(c.name + "|" + c.fingerprint).inserted else { continue }
                out.append(c)
            }
        }
        return out
    }

    /// Is there a login for this tool to use? GitHub's can be in the Keychain,
    /// so its settings file is enough.
    private func hasLogin(_ rel: String, _ cat: Int32) -> Bool {
        let p = home + "/" + rel
        guard FileManager.default.fileExists(atPath: p) else { return false }
        guard cat != Int32(KAI_SW_GIT_HOST), [".npmrc", ".pypirc", "gradle.properties", "settings.xml"].contains((p as NSString).lastPathComponent),
              let t = try? String(contentsOfFile: p, encoding: .utf8) else { return true }
        return kai_login_in_text(p, t) != 0
    }

    private func tool(_ path: String, _ n: String) -> ToolCopy? {
        var rel = [CChar](repeating: 0, count: 256)
        let base = n.hasPrefix("pip3") ? "pip" : n
        let cat = kai_sw_tool_login(base, &rel, rel.count)
        guard cat != 0, hasLogin(String(cString: rel), cat), let r = realpath(path, nil) else { return nil }
        defer { free(r) }
        let real = String(cString: r)
        guard FileManager.default.isExecutableFile(atPath: real), let h = FileHandle(forReadingAtPath: real) else { return nil }
        let head = (try? h.read(upToCount: 256)) ?? Data()
        try? h.close()
        var exe = real, script = ""
        if head.starts(with: Array("#!".utf8)) {
            let line = String(decoding: head, as: UTF8.self).split(separator: "\n").first.map(String.init) ?? ""
            let words = line.dropFirst(2).split(separator: " ").map(String.init)
            var run = words.first ?? ""
            if (run as NSString).lastPathComponent == "env" { run = words.dropFirst().first { !$0.hasPrefix("-") } ?? "" }
            let b = (run as NSString).lastPathComponent.lowercased()
            if ["sh", "bash", "zsh"].contains(b) {
                // gcloud is a shell script around its own Python program
                let lib = ((real as NSString).deletingLastPathComponent as NSString).deletingLastPathComponent + "/lib/\(n).py"
                guard n == "gcloud", FileManager.default.fileExists(atPath: lib) else { return nil }
                script = lib; exe = "/usr/bin/python3"
            } else {
                guard b.hasPrefix("python") || ["node", "ruby", "perl"].contains(b) else { return nil }
                script = real; exe = run.hasPrefix("/") ? run : "/usr/local/bin/" + run    // only its name counts here
            }
        }
        var name = [CChar](repeating: 0, count: 64)
        let sig = script.isEmpty ? Self.signature(real) : nil
        let claim = kai_sw_tool_claim(cat, home, home + "/" + String(cString: rel), exe, sig?.id ?? "", sig?.team ?? "",
                                      sig == nil ? 0 : 1, 0, script.isEmpty ? nil : script, 1, &name, name.count)
        let nm = String(cString: name)
        if claim == Int32(KAI_TOOL_DAILY) {
            var id = [CChar](repeating: 0, count: 65)
            guard kai_tool_day_id(nm, exe, script, &id) == 1 else { return nil }
            return ToolCopy(name: nm, command: script.isEmpty ? exe : script, exe: exe, fingerprint: String(cString: id), daily: true, script: script)
        }
        guard claim == Int32(KAI_TOOL_COPY) else { return nil }
        var fp = [CChar](repeating: 0, count: 65), cmd = [CChar](repeating: 0, count: 1024)
        guard kai_tool_fingerprint(real, 0, 0, 0, &fp, nil) == 1 else { return nil }
        kai_tool_command_path(real, &cmd, cmd.count)
        return ToolCopy(name: nm, command: String(cString: cmd), exe: real, fingerprint: String(cString: fp))
    }

    /// The developer signature, when it is valid.
    private static func signature(_ path: String) -> (id: String, team: String)? {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code,
              SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSStrictValidate), nil) == errSecSuccess else { return nil }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let d = info as? [String: Any] else { return nil }
        return (d[kSecCodeInfoIdentifier as String] as? String ?? "", d[kSecCodeInfoTeamIdentifier as String] as? String ?? "")
    }
}

/// A project's key file, judged by what it holds.
enum KeyFile {
    /// A key file's content id, or nil when it holds no private key.
    static func privateID(_ path: String) -> String? {
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        let h = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var st = stat()
        guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_size > 0, st.st_size <= 1 << 20,
              let d = try? h.read(upToCount: Int(st.st_size) + 1), d.count == Int(st.st_size) else { return nil }
        return d.withUnsafeBytes { raw -> String? in
            let c = raw.bindMemory(to: CChar.self)
            guard kai_is_keystore_name(path) == 1 || kai_pem_private_key_present(c.baseAddress, c.count) == 1 else { return nil }
            var id = [CChar](repeating: 0, count: 41)
            kai_git_blob_id(raw.baseAddress, raw.count, &id)
            return String(cString: id)
        }
    }
}
