// 2.0.1, needs the network: fresh clones of public projects (paths given) must
// lead to no question at all; everything that only looks public must not.
import Foundation
import KaiCore
var fails = 0
let out = NSLock()
func check(_ ok: Bool, _ n: String) { out.lock(); print((ok ? "  ok   " : "  FAIL ") + n); if !ok { fails += 1 }; out.unlock() }
let git = PublicKeyCheck.git!
let fm = FileManager.default
func g(_ d: String, _ a: [String]) { _ = PublicKeyCheck.run(git, ["-C", d, "-c", "user.name=t", "-c", "user.email=t@example.org"] + a, home: NSTemporaryDirectory(), seconds: 60) }

/// What the owner would be asked about: every private key that isn't public.
func asked(_ root: String) -> [String] {
    var open = Set<String>()
    if case .publicIDs(let ids) = PublicKeyCheck.check(project: root) { open = Set(ids) }
    return ProjectKeyList.files(root: root) { PublicKeyCheck.inProject(root, $0) }.map(\.0).filter { f in
        KeyFile.privateID(root + "/" + f).map { !open.contains($0) } ?? false
    }.sorted()
}
func keys(_ root: String) -> [String] {
    ProjectKeyList.files(root: root) { PublicKeyCheck.inProject(root, $0) }.map(\.0).filter { KeyFile.privateID(root + "/" + $0) != nil }.sorted()
}
/// A new key in its own file (openssl on this Mac), never printed.
func newKey(_ path: String) {
    let p = Process(); p.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
    p.arguments = ["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", path]
    p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
    try? p.run(); p.waitUntilExit()
}

let roots = CommandLine.arguments.dropFirst().map { String($0) }
DispatchQueue.concurrentPerform(iterations: roots.count) { i in
    let r = roots[i], t0 = Date(), n = keys(r).count, a = asked(r)
    check(n > 0 && a.isEmpty, "public project \(i + 1): \(n) private keys, \(a.count) questions (\(Int(Date().timeIntervalSince(t0))) s)")
}
// the last one is small: change it, copy it, disguise it
guard let small = roots.last, let one = keys(small).first else { print("  FAIL no key in the last project"); exit(1) }
let origin = (PublicKeyCheck.inProject(small, ["config", "--get", "remote.origin.url"]) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
newKey(small + "/" + one); newKey(small + "/added.key")
check(asked(small) == ["added.key", one].sorted(), "one key changed and one added: only those two")
g(small, ["add", "-A"]); g(small, ["commit", "-q", "-m", "local work"])
check(asked(small) == ["added.key", one].sorted(), "...also once committed here: the host doesn't have that commit")

let fake = small + "-private"
try? fm.createDirectory(atPath: fake, withIntermediateDirectories: true)
g(fake, ["init", "-q"]); newKey(fake + "/server.key")
g(fake, ["add", "-A"]); g(fake, ["commit", "-q", "-m", "x"]); g(fake, ["remote", "add", "origin", origin])
g(fake, ["update-ref", "refs/remotes/origin/HEAD", "HEAD"]); g(fake, ["update-ref", "refs/remotes/origin/main", "HEAD"])
check(asked(fake) == ["server.key"], "a private project made to look public: not public")
g(fake, ["remote", "set-url", "origin", "https://nowhere.invalid-host.example/x.git"])
check(asked(fake) == ["server.key"], "no answer from the host: the owner is asked")
try? fm.removeItem(atPath: fake + "/.git")
check(asked(fake) == ["server.key"], "the same without Git (an archive): one question")
try? fm.removeItem(atPath: fake)
print(fails == 0 ? "public projects: all passed" : "public projects: \(fails) failed")
exit(fails == 0 ? 0 : 1)
