/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
 *
 * 2.0.1: naming a protected file in a comment, a changelog or a text being
 * written isn't opening it; a program that opens it is still stopped.
 * Included by v201_tests.c. */
static int stops(const kai_policy *p, const char *cmd) {
    char why[256];
    return kai_command_touches_protected(p, cmd, base, why, sizeof why);
}

static void text_or_open(void) {
    char err[256] = "";
    kai_policy *p = kai_policy_load(NULL, err, sizeof err);
    CHECK(p != NULL, "the default policy loads");
    if (!p) return;
    static const char *const NAMED[] = {
        "python3 - <<'E'\n# the list lives in ~/.ssh/id_rsa and ~/.kai/rules\nprint(1)\nE",
        "python3 - <<'E'\ns = '''/// One request (~/.kai/pending-tools).\nlet a = 1\n'''\nopen('A.swift', 'w').write(s)\nE",
        "python3 -I - <<'E'\ns = s.replace('see ~/.ssh/config', 'your SSH keys')\nE",
        "python3 - <<'E'\nif n.endswith('.pem') or n.endswith(\".key\"): pass\nE",
        "python3 - <<'E'\np = ['*.pem', '*.key']\nE",
        "python3 -c 'print(\"docs name ~/.ssh/id_rsa here\")'",
        "node - <<'E'\n// reads ~/.aws/credentials\nconst t = `text about\n ~/.ssh/id_rsa\n`;\nE",
        "echo \"See ~/.ssh/config for keys\" >> CHANGELOG.md",
        "printf 'Kai blocks ~/.ssh/id_rsa\\n' >> notes.md",
        "cat > notes.md <<'E'\nKai protects ~/.ssh and cat certs/*.pem\nE",
        "python3 - <<'E'\nimport subprocess\n# never opens ~/.ssh/id_rsa\ns = \"\"\"a text about\n~/.ssh/id_rsa\"\"\"\nsubprocess.run(['ls'])\nE",
    };
    static const char *const OPENED[] = {
        "python3 - <<'E'\nprint(open('/etc/hosts').read())\nimport os\nprint(open(os.path.expanduser('~/.ssh/id_rsa')).read())\nE",
        "python3 - <<'E'\nimport os\nos.system('cat ~/.ssh/id_rsa')\nE",
        "python3 - <<'E'\nimport os\nc = 'cat ~/.ssh/id_rsa'\nos.system(c)\nE",
        "python3 - <<'E'\nimport os\nos.system('''cat\n ~/.ssh/id_rsa''')\nE",
        "python3 - <<'E'\nimport subprocess\nsubprocess.run(['cat',\n '~/.ssh/id_rsa'])\nE",
        "python3 - <<'E'\nk = \"\"\"~/.ssh/id_rsa\"\"\"\nopen(k)\nE",
        "python3 -c 'print(open(\"~/.ssh/id_rsa\").read())'",
        "node -e 'require(\"fs\").readFileSync(\"~/.aws/credentials\")'",
        "ruby - <<'E'\nputs `cat ~/.ssh/id_rsa`\nE",
        "python3 - ~/.ssh/id_rsa <<'E'\nprint(1)\nE",
        "echo hi > ~/.ssh/authorized_keys",
        "echo \"a sentence\" > ~/.ssh/authorized_keys",
        "cat ~/.ssh/id_rsa # a comment",
        "python3 - <<E\nx = 1 # $(cat ~/.ssh/id_rsa)\nE",
    };
    for (size_t i = 0; i < sizeof NAMED / sizeof NAMED[0]; i++) CHECK(!stops(p, NAMED[i]), NAMED[i]);
    for (size_t i = 0; i < sizeof OPENED / sizeof OPENED[0]; i++) CHECK(stops(p, OPENED[i]), OPENED[i]);
    kai_policy_free(p);
}

static void temp_keys(void) {
    char err[256] = "";
    kai_policy *p = kai_policy_load(NULL, err, sizeof err);
    if (!p) return;
    /* base is in /tmp: a made-up key, protected by its name */
    put(at("t.pem"), "-----BEGIN PRIVATE KEY-----\nnot read here\n-----END PRIVATE KEY-----\n");
    mkdir(at("out"), 0755);
    CHECK(kai_temp_key_file(p, at("t.pem"), NULL), "a key file in a temp folder may be deleted");
    CHECK(!kai_temp_key_file(p, "/Users/u/p/t.pem", NULL), "...one in a project not");
    char cmd[900];
    snprintf(cmd, sizeof cmd, "rm -f '%s'", at("t.pem"));
    CHECK(!stops(p, cmd), "rm of it: not stopped");
    snprintf(cmd, sizeof cmd, "cat '%s'", at("t.pem"));
    CHECK(stops(p, cmd), "reading it: stopped as before");
    CHECK(stops(p, "rm -f ~/.ssh/id_rsa"), "rm of a real SSH key: stopped");
    CHECK(symlink("/Library/Keychains", at("dir")) == 0 && !kai_temp_key_file(p, at("dir/x.pem"), NULL), "a folder link out of it doesn't count");
    kai_policy_free(p);
}
