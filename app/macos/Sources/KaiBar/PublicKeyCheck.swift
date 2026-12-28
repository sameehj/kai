// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
//
// 2.0.1: is a key in this project one that anyone can download? Kai asks the
// project's own host for the exact commit, without a login. What the host
// hands to a stranger is no secret. There is no list of known projects.
//
// Kai never opens the project's key files here: it asks for the commit's own
// key files (*.pem, *.key, *.p12, ...), and keeps the Git ids of the ones the host really sent.
// Foundation only (tests/app/tools_main.swift).
import Foundation

enum PublicKeyCheck {
    /// The address to ask, for a remote as Git has it: https only, a public
    /// host name, no login in it. nil = don't ask.
    static func address(_ remote: String) -> String? {
        let r = remote.trimmingCharacters(in: .whitespacesAndNewlines)
        var host = "", path = ""
        if r.contains("://") {
            guard let u = URLComponents(string: r), let h = u.host, let s = u.scheme?.lowercased(),
                  ["https", "http", "ssh", "git"].contains(s), u.query == nil, u.fragment == nil else { return nil }
            if s == "https" || s == "http", let p = u.port, p != 443 && p != 80 { return nil }
            host = h; path = u.path
        } else {                                          // git@host:owner/repo.git
            guard let colon = r.firstIndex(of: ":"), !r.hasPrefix("/"), !r.hasPrefix(".") else { return nil }
            let left = String(r[..<colon])
            host = left.split(separator: "@", omittingEmptySubsequences: false).last.map(String.init) ?? ""
            path = "/" + r[r.index(after: colon)...].drop { $0 == "/" }
        }
        host = host.lowercased()
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        let ok = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz0123456789-.")
        guard labels.count >= 2, !labels.contains(""), host.unicodeScalars.allSatisfy(ok.contains),
              let top = labels.last, top.contains(where: \.isLetter),      // not an IP address
              !["local", "localhost", "internal", "lan", "home", "corp", "test", "invalid"].contains(String(top)) else { return nil }
        let pathOK = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "/._-~+"))
        guard path.count > 1, path.unicodeScalars.allSatisfy(pathOK.contains), !path.contains("..") else { return nil }
        return "https://" + host + path
    }

    static func isKeyName(_ p: String) -> Bool {
        ProjectKeyList.isKeyName(p)
    }
    static func isID(_ s: String) -> Bool { s.count == 40 && s.allSatisfy { $0.isHexDigit && !$0.isUppercase } }

    /// `git ls-tree -r -z`: the ids of the key-named regular files.
    static func keyIDs(tree: String) -> [String] {
        var seen = Set<String>(), out: [String] = []
        for e in tree.split(separator: "\0") {            // "100644 blob <id>\t<path>"
            guard let tab = e.firstIndex(of: "\t") else { continue }
            let f = e[..<tab].split(separator: " ")
            guard f.count == 3, f[0].hasPrefix("100"), f[1] == "blob", isID(String(f[2])),
                  isKeyName(String(e[e.index(after: tab)...])), seen.insert(String(f[2])).inserted else { continue }
            out.append(String(f[2]))
        }
        return out
    }
    /// `git cat-file --batch-check`: the ids that are really there.
    static func present(batch: String) -> [String] {
        batch.split(separator: "\n").compactMap { l in
            let f = l.split(separator: " ")
            return f.count == 3 && f[1] == "blob" && isID(String(f[0])) ? String(f[0]) : nil
        }
    }

    // MARK: running Git

    /// Apple's git, where it is installed (never the /usr/bin stub, which
    /// opens an install window, and never another copy).
    static var git: String? {
        ["/Library/Developer/CommandLineTools/usr/bin/git", "/Applications/Xcode.app/Contents/Developer/usr/bin/git"]
            .first { FileManager.default.isExecutableFile(atPath: $0) }
    }

    /// No settings but Kai's own: no login, no helper, no hook, https only.
    static func run(_ git: String, _ args: [String], home: String, input: String? = nil, seconds: Double) -> String? {
        let p = Process(), out = Pipe(), inp = Pipe()
        p.executableURL = URL(fileURLWithPath: git)
        p.arguments = ["-c", "credential.helper=", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
                       "-c", "http.followRedirects=initial", "-c", "maintenance.auto=false", "-c", "gc.auto=0"] + args
        p.environment = ["HOME": home, "PATH": "/usr/bin:/bin", "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
                         "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "/usr/bin/false",
                         "GIT_ALLOW_PROTOCOL": "https", "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_REPLACE_OBJECTS": "1"]
        p.standardOutput = out; p.standardError = FileHandle.nullDevice
        p.standardInput = input == nil ? FileHandle.nullDevice : inp
        guard (try? p.run()) != nil else { return nil }
        let stop = DispatchWorkItem { if p.isRunning { p.terminate() } }
        DispatchQueue.global().asyncAfter(deadline: .now() + seconds, execute: stop)
        if let input {
            DispatchQueue.global().async {
                try? inp.fileHandleForWriting.write(contentsOf: Data(input.utf8)); try? inp.fileHandleForWriting.close()
            }
        }
        let d = out.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit(); stop.cancel()
        return p.terminationStatus == 0 ? String(decoding: d, as: UTF8.self) : nil
    }

    enum Result: Equatable { case none, notPublic, publicIDs([String]) }   // none: no key-named files here

    /// The project's key files as last committed (empty = none, nil = no answer),
    /// to notice when they change. Asks only the project's own folder.
    static func committedKeys(project root: String) -> [String]? {
        guard let git else { return nil }
        let t = run(git, ["-c", "safe.directory=*", "-C", root, "ls-tree", "-r", "-z", "HEAD"], home: NSTemporaryDirectory(), seconds: 15)
        return t.map { keyIDs(tree: $0).sorted() }
    }

    /// One git command in the project, for the lists of its own files.
    static func inProject(_ root: String, _ args: [String]) -> String? {
        git.flatMap { run($0, ["-c", "safe.directory=*", "-C", root] + args, home: NSTemporaryDirectory(), seconds: 20) }
    }

    /// Ask the project's own host. Off the main thread: it can take a while.
    static func check(project root: String) -> Result {
        guard let git, let tmp = try? FileManager.default.url(for: .itemReplacementDirectory, in: .userDomainMask,
              appropriateFor: URL(fileURLWithPath: NSTemporaryDirectory()), create: true).path else { return .notPublic }
        defer { try? FileManager.default.removeItem(atPath: tmp) }
        func local(_ a: [String]) -> String? {
            run(git, ["-c", "safe.directory=*", "-C", root] + a, home: tmp, seconds: 15)?.trimmingCharacters(in: .newlines)
        }
        guard let head = local(["rev-parse", "--verify", "HEAD^{commit}"]), isID(head) else { return .notPublic }
        guard let mine = local(["ls-tree", "-r", "-z", "HEAD"]), !keyIDs(tree: mine).isEmpty else { return .none }
        guard let remote = local(["config", "--get", "remote.origin.url"]), let url = address(remote) else { return .notPublic }
        // this commit, else the newest one below it that was pushed
        var commits = [head]
        for r in ["@{upstream}", "refs/remotes/origin/HEAD"] {
            if let c = local(["merge-base", "HEAD", r]), isID(c), !commits.contains(c) { commits.append(c) }
        }
        let bare = tmp + "/r"
        guard run(git, ["init", "-q", "--bare", bare], home: tmp, seconds: 15) != nil else { return .notPublic }
        for c in commits {
            guard run(git, ["-C", bare, "fetch", "-q", "--depth=1", "--no-tags", "--filter=blob:none", url, c], home: tmp, seconds: 60) != nil,
                  let tree = run(git, ["-C", bare, "ls-tree", "-r", "-z", c], home: tmp, seconds: 30) else { continue }
            let ids = keyIDs(tree: tree)
            guard !ids.isEmpty, ids.count <= 20_000 else { return .notPublic }
            let list = ids.joined(separator: "\n") + "\n"
            _ = run(git, ["-C", bare, "fetch", "-q", "--no-tags", "--no-write-fetch-head", "--stdin", url], home: tmp, input: list, seconds: 60)
            let got = present(batch: run(git, ["-C", bare, "cat-file", "--batch-check"], home: tmp, input: list, seconds: 60) ?? "")
            return got.isEmpty ? .notPublic : .publicIDs(got)
        }
        return .notPublic
    }
}
