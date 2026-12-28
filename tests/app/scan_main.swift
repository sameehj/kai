// 2.0.1: the one list after the update: which tools are on it. Fake tools and a
// fake login in a new home folder; nothing of this Mac's owner is opened.
import Foundation
import KaiCore
var fails = 0
func check(_ ok: Bool, _ n: String) { print((ok ? "  ok   " : "  FAIL ") + n); if !ok { fails += 1 } }

let fm = FileManager.default
let made = fm.temporaryDirectory.appendingPathComponent("kai-scan-" + UUID().uuidString).path
try? fm.createDirectory(atPath: made, withIntermediateDirectories: true)
let r = realpath(made, nil)!
let home = String(cString: r); free(r)
func put(_ p: String, _ t: String, mode: Int = 0o644) {
    let f = home + "/" + p
    try? fm.createDirectory(atPath: (f as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
    fm.createFile(atPath: f, contents: Data(t.utf8), attributes: [.posixPermissions: mode])
}
func names() -> [String] { ToolScan(home: home).tools().filter { $0.file.hasPrefix(home) }.map(\.name) }

// a program called gh, from its source
put("gh.c", "int main(void) { return 0; }\n")
let cc = Process()
cc.executableURL = URL(fileURLWithPath: "/usr/bin/cc")
try? fm.createDirectory(atPath: home + "/.local/bin", withIntermediateDirectories: true)
cc.arguments = ["-o", home + "/.local/bin/gh", home + "/gh.c"]
try? cc.run(); cc.waitUntilExit()
put(".local/lib/awscli/bin/aws", "#!/usr/bin/env python3\nprint(1)\n", mode: 0o755)
try? fm.createSymbolicLink(atPath: home + "/.local/bin/aws", withDestinationPath: "../lib/awscli/bin/aws")
put(".local/lib/node_modules/npm/bin/npm-cli.js", "#!/usr/bin/env node\n", mode: 0o755)
try? fm.createSymbolicLink(atPath: home + "/.local/bin/npm", withDestinationPath: "../lib/node_modules/npm/bin/npm-cli.js")
put(".local/bin/ls-things", "#!/bin/sh\n", mode: 0o755)

check(names().isEmpty, "no logins: nothing to list")
put(".config/gh/hosts.yml", "github.com:\n    user: someone\n")
put(".aws/credentials", "[default]\n")
put(".npmrc", "registry=https://registry.example.org/\n")
var l = ToolScan(home: home).tools().filter { $0.file.hasPrefix(home) }
check(l.map(\.name).sorted() == ["aws", "gh"], "the tools with a login; npm without one isn't asked about")
let gh = l.first { $0.name == "gh" }, aws = l.first { $0.name == "aws" }
check(gh?.daily == false && gh?.command == home + "/.local/bin/gh", "gh: an exact copy, with its place")
check(aws?.daily == true && aws?.script == home + "/.local/lib/awscli/bin/aws", "aws: daily, by its script")
put(".npmrc", "//registry.example.org/:_authToken=" + String(UUID().uuidString.prefix(12)) + "\n")
check(names().sorted() == ["aws", "gh", "npm"], "...npm with one is")

// the rule that keeps a listed tool working ends within a week, and is for this copy
let key = (0..<32).map { UInt8($0) }, now = Int64(Date().timeIntervalSince1970)
if let gh {
    let id = KAI_TOOL_IDENTITY + gh.fingerprint, op = Int32(KAI_OP_TOOL.rawValue)
    let week = kai_rule_build_json_migrated("a", id, "gh", gh.command, op, now, now + 7 * 86_400, key, key.count)
    let more = kai_rule_build_json_migrated("b", id, "gh", gh.command, op, now, now + 8 * 86_400, key, key.count)
    check(week != nil && more == nil, "a listed tool keeps working for a week, never longer")
    free(week); free(more)
}
try? fm.removeItem(atPath: home)
print(fails == 0 ? "scan: all passed" : "scan: \(fails) failed")
exit(fails == 0 ? 0 : 1)
