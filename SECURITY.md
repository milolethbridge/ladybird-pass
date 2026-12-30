# Security policy

## Reporting a vulnerability

Please report security issues privately through GitHub's **Report a vulnerability** button on this repository (Security tab → Advisories). Do not open a public issue for a vulnerability until a fix has been released.

## Threat model

Ladybird Pass is a local password manager for Ladybird Browser on Windows.

- **Protects against:** other Windows users on the same machine, someone who gets a copy of `vault.dat` without your Windows login, and casual inspection of the vault file.
- **Does not protect against:** malware or a script running as your Windows user. The vault key is wrapped with DPAPI (`CurrentUser`), so any process running under your account can unwrap it; there is no master password.
- The extension requests `<all_urls>` access because it detects login forms and fills them on any site. Credentials are kept in memory in the extension's background page and content scripts while a page is open.
- The extension and native host are unsigned. Verify the source and build it yourself.

## Scope

The following are in scope: bypassing origin/site matching so credentials are offered or filled on a site they were not saved for; escaping the extension page or native host; reading `vault.dat` without DPAPI; tampering with the vault without detection.

Known limitations (no master password, no protection from malware running as the user) are documented in the README and are not vulnerabilities.
