# Personal space plan (issue #472)

1. `test/issue-472-personal-space.test.js`: real server, two accounts; every path
   in the design denies, then share file, folder, everything, then revoke. RED.
2. `server.js`: grant helpers, private defaults, admin rule, upload/approval
   ownership, history, `/account-access`, groups on file sharing. GREEN.
3. Workspace UI: "Compartilhar tudo" reusing the existing access dialog, with groups.
4. Update older tests that relied on the shared root by granting access explicitly.
