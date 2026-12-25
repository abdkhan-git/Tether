//! What may be shared, and what a share leaves out (docs/drive-design.md,
//! "Decided"). Pure: the daemon asks the OS for the paths, attributes and
//! the first bytes of a file, and these functions decide.

/// Why a folder cannot be shared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Blocked {
    /// Not an absolute path.
    NotAbsolute,
    /// A path with `.`, `..` or a short (8.3) name in it: the daemon must
    /// pass the long, resolved path, so the checks below see the real place.
    NotCanonical,
    /// A whole drive (or a network share's root, or `/`).
    Root,
    /// A system place (the Windows folder, Program Files, ProgramData,
    /// AppData, Tether's own data) or a folder inside one.
    System,
    /// The whole user folder.
    Home,
    /// A folder that contains one of the places above.
    ContainsBlocked,
}

/// The places on this device that cannot be shared, as the daemon finds them.
#[derive(Debug, Clone, Default)]
pub struct Places {
    /// The user's own folder: it cannot be shared whole (nor anything that
    /// contains it), but folders inside it can.
    pub home: Option<String>,
    /// Places that cannot be shared, with everything inside them and every
    /// folder that contains them.
    pub system: Vec<String>,
}

/// A path split into its parts, for comparing places: the root (a drive such
/// as `c:`, a network share's `\\server\share`, or `/`), then the parts.
/// Windows paths compare without regard to case.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Split {
    root: String,
    parts: Vec<String>,
}

fn split(path: &str) -> Result<Split, Blocked> {
    let mut p = path.trim().to_string();
    for prefix in [r"\\?\UNC\", r"\\.\UNC\"] {
        if let Some(rest) = p.strip_prefix(prefix) {
            p = format!(r"\\{rest}");
        }
    }
    for prefix in [r"\\?\", r"\\.\"] {
        if let Some(rest) = p.strip_prefix(prefix) {
            p = rest.to_string();
        }
    }
    let bytes = p.as_bytes();
    let windows_drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    let unc = p.starts_with(r"\\") || p.starts_with("//");
    let (root, rest, windows) = if windows_drive {
        let rest = &p[2..];
        if !(rest.is_empty() || rest.starts_with(['\\', '/'])) {
            return Err(Blocked::NotAbsolute); // "C:folder" is relative to C:'s current folder
        }
        (p[..2].to_ascii_lowercase(), rest.to_string(), true)
    } else if unc {
        let mut it = p[2..].split(['\\', '/']).filter(|s| !s.is_empty());
        let (Some(server), Some(share)) = (it.next(), it.next()) else { return Err(Blocked::Root) };
        let root = format!(r"\\{}\{}", server, share).to_lowercase();
        (root, it.collect::<Vec<_>>().join("/"), true)
    } else if p.starts_with('/') {
        ("/".to_string(), p.clone(), false)
    } else {
        return Err(Blocked::NotAbsolute);
    };
    let mut parts = Vec::new();
    for part in rest.split(['\\', '/']).filter(|s| !s.is_empty()) {
        // Windows ignores trailing dots and spaces in a name: "Windows. " is "Windows".
        let part = if windows { part.trim_end_matches(['.', ' ']) } else { part };
        if part.is_empty() || part == "." || part == ".." || (windows && short_name(part)) {
            return Err(Blocked::NotCanonical);
        }
        parts.push(if windows { part.to_lowercase() } else { part.to_string() });
    }
    Ok(Split { root, parts })
}

/// An 8.3 short name such as `PROGRA~1` or `MICROS~2.TXT`.
fn short_name(part: &str) -> bool {
    let stem = part.split('.').next().unwrap_or("");
    let Some((head, digits)) = stem.split_once('~') else { return false };
    !head.is_empty() && head.len() <= 6 && !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

fn inside(inner: &Split, outer: &Split) -> bool {
    inner.root == outer.root
        && inner.parts.len() >= outer.parts.len()
        && inner.parts[..outer.parts.len()] == outer.parts
}

/// May `path` be shared? `path` should be the long, resolved path of a
/// folder (the daemon resolves links and short names first).
pub fn check_folder(path: &str, places: &Places) -> Result<(), Blocked> {
    let folder = split(path)?;
    if folder.parts.is_empty() {
        return Err(Blocked::Root);
    }
    let home = places.home.as_deref().map(split);
    if let Some(Ok(home)) = &home {
        if folder == *home {
            return Err(Blocked::Home); // the clearest reason, though it also holds AppData
        }
    }
    for place in &places.system {
        let Ok(place) = split(place) else { continue };
        if inside(&folder, &place) {
            return Err(Blocked::System);
        }
        if inside(&place, &folder) {
            return Err(Blocked::ContainsBlocked);
        }
    }
    if let Some(Ok(home)) = home {
        if inside(&home, &folder) {
            return Err(Blocked::ContainsBlocked);
        }
    }
    Ok(())
}

/// Why a file or folder inside a share is left out by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LeftOut {
    /// A key, a credential store or an environment file.
    Secret,
    /// Files the OS makes by itself (`Thumbs.db`, `.DS_Store`).
    Clutter,
    /// Temporary, lock and half-downloaded files.
    Temporary,
    /// Hidden or system files (by the OS attribute, not by a leading dot).
    Hidden,
}

/// The share's switches for what is left out (all on by default).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaveOut {
    pub secrets: bool,
    pub clutter: bool,
    pub temporary: bool,
    pub hidden: bool,
}

impl Default for LeaveOut {
    fn default() -> Self {
        LeaveOut { secrets: true, clutter: true, temporary: true, hidden: true }
    }
}

impl LeaveOut {
    fn applies(&self, why: LeftOut) -> bool {
        match why {
            LeftOut::Secret => self.secrets,
            LeftOut::Clutter => self.clutter,
            LeftOut::Temporary => self.temporary,
            LeftOut::Hidden => self.hidden,
        }
    }
}

const SECRET_DIRS: &[&str] = &[".ssh", ".gnupg", ".aws", ".azure", ".kube", ".docker", ".password-store"];
const SECRET_FILES: &[&str] = &[
    ".netrc",
    "_netrc",
    ".git-credentials",
    ".pgpass",
    ".npmrc",
    ".pypirc",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "id_ecdsa_sk",
    "id_ed25519_sk",
];
const SECRET_EXTENSIONS: &[&str] = &["key", "p12", "pfx", "kdbx", "keystore", "jks", "ppk", "gpg", "asc"];
/// Environment files that are templates, kept: `.env.example` and the like.
const ENV_TEMPLATES: &[&str] = &["example", "sample", "template", "dist", "defaults"];
const CLUTTER: &[&str] =
    &["thumbs.db", "ehthumbs.db", "desktop.ini", ".ds_store", "$recycle.bin", "system volume information"];
const TEMP_EXTENSIONS: &[&str] = &["tmp", "temp", "swp", "swo", "partial", "part", "crdownload", "download"];

/// Is this file or folder left out by default, and why? `hidden` is the OS's
/// hidden or system attribute. Applies to the name alone; a file whose first
/// bytes are a private key is caught by [`looks_like_private_key`].
pub fn left_out(name: &str, is_dir: bool, hidden: bool) -> Option<LeftOut> {
    let lower = name.to_lowercase();
    let ext =
        lower.rsplit_once('.').map(|(_, e)| e).filter(|_| !lower.starts_with('.') || lower.matches('.').count() > 1);
    if is_dir {
        if SECRET_DIRS.contains(&lower.as_str()) {
            return Some(LeftOut::Secret);
        }
    } else {
        let env = lower == ".env"
            || lower
                .strip_prefix(".env.")
                .is_some_and(|rest| !ENV_TEMPLATES.contains(&rest.rsplit('.').next().unwrap_or("")));
        if env || SECRET_FILES.contains(&lower.as_str()) || ext.is_some_and(|e| SECRET_EXTENSIONS.contains(&e)) {
            return Some(LeftOut::Secret);
        }
        if lower.starts_with("~$")
            || lower.starts_with(".~lock.")
            || lower.ends_with('~')
            || ext.is_some_and(|e| TEMP_EXTENSIONS.contains(&e))
        {
            return Some(LeftOut::Temporary);
        }
    }
    if CLUTTER.contains(&lower.as_str()) {
        return Some(LeftOut::Clutter);
    }
    hidden.then_some(LeftOut::Hidden)
}

/// [`left_out`], subject to the share's switches.
pub fn leaves_out(name: &str, is_dir: bool, hidden: bool, switches: &LeaveOut) -> Option<LeftOut> {
    left_out(name, is_dir, hidden).filter(|why| switches.applies(*why))
}

/// Do these first bytes of a file hold a private key (PEM or OpenSSH)?
/// Certificates and public keys are not secrets.
pub fn looks_like_private_key(first: &[u8]) -> bool {
    let text = String::from_utf8_lossy(&first[..first.len().min(4096)]);
    text.lines().any(|l| {
        let l = l.trim();
        l.starts_with("-----BEGIN ") && l.ends_with("PRIVATE KEY-----")
            || l == "-----BEGIN PGP PRIVATE KEY BLOCK-----"
            || l == "PuTTY-User-Key-File-2: ssh-rsa"
            || l.starts_with("PuTTY-User-Key-File-")
    })
}

/// Extensions of files that run code when opened (Windows, macOS, Linux).
const PROGRAMS: &[&str] = &[
    "exe",
    "com",
    "scr",
    "pif",
    "cpl",
    "msi",
    "msix",
    "msp",
    "appx",
    "appxbundle",
    "msixbundle",
    "application",
    "gadget",
    "bat",
    "cmd",
    "ps1",
    "psm1",
    "psd1",
    "vbs",
    "vbe",
    "js",
    "jse",
    "wsf",
    "wsh",
    "wsc",
    "hta",
    "msc",
    "reg",
    "lnk",
    "url",
    "scf",
    "inf",
    "jar",
    "sh",
    "bash",
    "command",
    "app",
    "dmg",
    "pkg",
    "deb",
    "rpm",
    "appimage",
    "run",
    "py",
    "pyw",
    "library-ms",
    "searchconnector-ms",
    "settingcontent-ms",
    "chm",
    "xll",
    "xlam",
    "ppam",
    "docm",
    "xlsm",
    "pptm",
];

/// Does opening this file run code? (Programs, scripts, installers,
/// shortcuts, documents with macros.) Decided from the name alone, the same
/// way on every device: a peer's flag is never trusted. Windows ignores
/// trailing dots and spaces, so `evil.exe. ` counts as `.exe`.
pub fn is_program(name: &str) -> bool {
    let name = name.trim_end_matches(['.', ' ']).to_lowercase();
    name.rsplit_once('.').is_some_and(|(stem, ext)| !stem.is_empty() && PROGRAMS.contains(&ext))
}

// ---------------------------------------------------------------------------
// `.tetherignore`: gitignore syntax.
// ---------------------------------------------------------------------------

/// One line of an ignore file.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Rule {
    negate: bool,
    dir_only: bool,
    /// Matched against the whole path below the file's folder (it had a `/`
    /// before its end), or else against the last part at any depth.
    anchored: bool,
    parts: Vec<String>,
}

/// The rules of one ignore file (`.tetherignore`, or `.gitignore` when the
/// share honours it), for paths below the folder it is in. Supports `*`,
/// `?`, `[abc]`, `[a-z]`, `[!abc]`, `**`, a leading `/`, a trailing `/` and
/// `!`; the last rule that matches decides. As in git, nothing inside a
/// folder that is ignored can be brought back (the scanner does not go in).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ignore {
    rules: Vec<Rule>,
}

/// Most rules read from one ignore file, and the longest line.
pub const MAX_IGNORE_RULES: usize = 1_000;
pub const MAX_IGNORE_LINE: usize = 1_024;

impl Ignore {
    pub fn parse(text: &str) -> Ignore {
        let mut rules = Vec::new();
        for line in text.lines().take(MAX_IGNORE_RULES * 4) {
            if rules.len() >= MAX_IGNORE_RULES || line.len() > MAX_IGNORE_LINE {
                continue;
            }
            let mut l = line.trim_end();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            let negate = l.starts_with('!');
            if negate {
                l = &l[1..];
            }
            let l = l.strip_prefix('\\').unwrap_or(l); // "\#name", "\!name"
            let dir_only = l.ends_with('/');
            let l = l.trim_end_matches('/');
            let anchored = l.contains('/');
            let parts: Vec<String> =
                l.trim_start_matches('/').split('/').filter(|p| !p.is_empty()).map(str::to_string).collect();
            if !parts.is_empty() {
                rules.push(Rule { negate, dir_only, anchored, parts });
            }
        }
        Ignore { rules }
    }

    /// Ignored (`Some(true)`), brought back by a `!` rule (`Some(false)`), or
    /// not mentioned (`None`). `path` is relative to the ignore file's folder.
    pub fn decide(&self, path: &[&str], is_dir: bool) -> Option<bool> {
        let mut verdict = None;
        for rule in &self.rules {
            if rule.dir_only && !is_dir {
                continue;
            }
            let hit = if rule.anchored {
                parts_match(&rule.parts, path)
            } else {
                path.last().is_some_and(|last| glob(&rule.parts[0], last))
            };
            if hit {
                verdict = Some(!rule.negate);
            }
        }
        verdict
    }
}

fn parts_match(pattern: &[String], path: &[&str]) -> bool {
    match pattern.split_first() {
        None => path.is_empty(),
        Some((first, rest)) if first == "**" => (0..=path.len()).any(|skip| parts_match(rest, &path[skip..])),
        Some((first, rest)) => path.split_first().is_some_and(|(p, more)| glob(first, p) && parts_match(rest, more)),
    }
}

/// Match one path part against one pattern part (`*`, `?`, classes).
fn glob(pattern: &str, name: &str) -> bool {
    let (p, n): (Vec<char>, Vec<char>) = (pattern.chars().collect(), name.chars().collect());
    // Iterative matching with one backtrack point for the last `*`.
    let (mut pi, mut ni) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ni < n.len() {
        if pi < p.len() {
            match p[pi] {
                '*' => {
                    star = Some((pi, ni));
                    pi += 1;
                    continue;
                }
                '?' => {
                    pi += 1;
                    ni += 1;
                    continue;
                }
                '[' => {
                    if let Some((matched, len)) = class(&p[pi..], n[ni]) {
                        if matched {
                            pi += len;
                            ni += 1;
                            continue;
                        }
                    } else if n[ni] == '[' {
                        pi += 1;
                        ni += 1;
                        continue;
                    }
                }
                c if c == n[ni] => {
                    pi += 1;
                    ni += 1;
                    continue;
                }
                _ => {}
            }
        }
        match star {
            Some((sp, sn)) => {
                pi = sp + 1;
                ni = sn + 1;
                star = Some((sp, sn + 1));
            }
            None => return false,
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

/// A `[...]` class at the start of `p`: whether `c` is in it, and its length.
/// `None` when it is not a complete class (then `[` is literal).
fn class(p: &[char], c: char) -> Option<(bool, usize)> {
    let mut i = 1;
    let negate = matches!(p.get(i), Some('!') | Some('^'));
    if negate {
        i += 1;
    }
    let mut hit = false;
    let mut first = true;
    while i < p.len() {
        if p[i] == ']' && !first {
            return Some((hit != negate, i + 1));
        }
        if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
            hit |= p[i] <= c && c <= p[i + 2];
            i += 3;
        } else {
            hit |= p[i] == c;
            i += 1;
        }
        first = false;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn places() -> Places {
        Places {
            home: Some(r"C:\Users\abd".into()),
            system: vec![
                r"C:\Windows".into(),
                r"C:\Program Files".into(),
                r"C:\Program Files (x86)".into(),
                r"C:\ProgramData".into(),
                r"C:\Users\abd\AppData".into(),
            ],
        }
    }

    #[test]
    fn whole_drives_system_places_and_the_home_folder_cannot_be_shared() {
        let p = places();
        for (path, why) in [
            (r"C:\", Blocked::Root),
            ("C:", Blocked::Root),
            (r"\\?\C:\", Blocked::Root),
            (r"\\nas\media", Blocked::Root),
            (r"\\?\UNC\nas\media\", Blocked::Root),
            ("/", Blocked::Root),
            (r"C:\Windows", Blocked::System),
            (r"c:\windows\system32", Blocked::System),
            (r"C:\WINDOWS. \Temp", Blocked::System), // trailing dots and spaces are ignored by Windows
            (r"C:/Program Files/App", Blocked::System),
            (r"C:\Users\abd\AppData\Local\Tether", Blocked::System),
            (r"C:\Users\abd", Blocked::Home),
            (r"C:\Users\ABD\", Blocked::Home),
            (r"C:\Users", Blocked::ContainsBlocked),
            (r"C:\PROGRA~1", Blocked::NotCanonical),
            (r"C:\Users\abd\..\other", Blocked::NotCanonical),
            (r"C:\Users\abd\.\Projects", Blocked::NotCanonical),
            ("Projects", Blocked::NotAbsolute),
            (r"C:Projects", Blocked::NotAbsolute),
        ] {
            assert_eq!(check_folder(path, &p), Err(why), "{path}");
        }
        for ok in [
            r"C:\Users\abd\Projects",
            r"C:\Users\abd\Documents\Clients",
            r"D:\Photos",
            r"\\?\C:\Users\abd\Projects",
            r"\\nas\media\Films",
            r"C:\Users\abd\AppDataBackup", // a sibling with a longer name is not inside AppData
        ] {
            assert_eq!(check_folder(ok, &p), Ok(()), "{ok}");
        }
    }

    #[test]
    fn unix_paths_keep_their_case() {
        let p = Places { home: Some("/home/abd".into()), system: vec!["/etc".into(), "/usr".into()] };
        assert_eq!(check_folder("/home/abd", &p), Err(Blocked::Home));
        assert_eq!(check_folder("/home", &p), Err(Blocked::ContainsBlocked));
        assert_eq!(check_folder("/usr/share", &p), Err(Blocked::System));
        assert_eq!(check_folder("/home/abd/Projects", &p), Ok(()));
        assert_eq!(check_folder("/Etc", &p), Ok(()), "a different folder on a case-sensitive system");
    }

    #[test]
    fn secrets_clutter_temporary_and_hidden_files_are_left_out() {
        for (name, dir, why) in [
            (".ssh", true, LeftOut::Secret),
            (".AWS", true, LeftOut::Secret),
            (".env", false, LeftOut::Secret),
            (".env.local", false, LeftOut::Secret),
            (".env.production", false, LeftOut::Secret),
            ("id_ed25519", false, LeftOut::Secret),
            ("server.key", false, LeftOut::Secret),
            ("cert.PFX", false, LeftOut::Secret),
            ("Passwords.kdbx", false, LeftOut::Secret),
            (".git-credentials", false, LeftOut::Secret),
            ("Thumbs.db", false, LeftOut::Clutter),
            (".DS_Store", false, LeftOut::Clutter),
            ("desktop.ini", false, LeftOut::Clutter),
            ("~$Report.docx", false, LeftOut::Temporary),
            ("film.mp4.crdownload", false, LeftOut::Temporary),
            ("notes.txt.swp", false, LeftOut::Temporary),
            ("draft.txt~", false, LeftOut::Temporary),
        ] {
            assert_eq!(left_out(name, dir, false), Some(why), "{name}");
        }
        for kept in [".env.example", ".env.sample", "id_ed25519.pub", ".gitignore", "env.ts", "key.txt", ".ssh"] {
            assert_eq!(left_out(kept, false, false), None, "{kept}");
        }
        assert_eq!(left_out("photo.jpg", false, true), Some(LeftOut::Hidden));
        let off = LeaveOut { hidden: false, ..LeaveOut::default() };
        assert_eq!(leaves_out("photo.jpg", false, true, &off), None);
        assert_eq!(leaves_out(".env", false, false, &off), Some(LeftOut::Secret));
    }

    #[test]
    fn private_keys_are_found_by_content() {
        assert!(looks_like_private_key(b"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk"));
        assert!(looks_like_private_key(b"junk\n-----BEGIN RSA PRIVATE KEY-----\n"));
        assert!(looks_like_private_key(b"-----BEGIN PRIVATE KEY-----"));
        assert!(!looks_like_private_key(b"-----BEGIN CERTIFICATE-----\nMIIB"));
        assert!(!looks_like_private_key(b"-----BEGIN PUBLIC KEY-----"));
        assert!(!looks_like_private_key(b"just a note about PRIVATE KEY handling"));
    }

    #[test]
    fn programs_are_known_by_extension_however_they_are_dressed() {
        for p in ["setup.exe", "SETUP.EXE", "evil.exe. ", "run.ps1", "a.b.cmd", "x.lnk", "macro.docm", "tool.AppImage"]
        {
            assert!(is_program(p), "{p}");
        }
        for not in ["report.pdf", "exe", ".exe", "notes.txt", "photo.jpg", "data.json", "exe.txt"] {
            assert!(!is_program(not), "{not}");
        }
    }

    #[test]
    fn ignore_files_follow_gitignore() {
        let ig = Ignore::parse(
            "# build output\nnode_modules/\ntarget\n*.log\n!keep.log\n/dist\ndocs/**/draft-*.md\n*.py[cod]\n\\#hash\nlogs/*.txt\n",
        );
        let d = |p: &str, dir: bool| ig.decide(&p.split('/').collect::<Vec<_>>(), dir);
        assert_eq!(d("node_modules", true), Some(true));
        assert_eq!(d("app/node_modules", true), Some(true));
        assert_eq!(d("node_modules", false), None, "a trailing slash means folders only");
        assert_eq!(d("target", false), Some(true));
        assert_eq!(d("crate/target", true), Some(true));
        assert_eq!(d("a/b/c.log", false), Some(true));
        assert_eq!(d("keep.log", false), Some(false), "brought back by !");
        assert_eq!(d("dist", true), Some(true));
        assert_eq!(d("app/dist", true), None, "a leading slash anchors to the file's folder");
        assert_eq!(d("docs/draft-1.md", false), Some(true), "** matches no folders");
        assert_eq!(d("docs/a/b/draft-2.md", false), Some(true));
        assert_eq!(d("docs/a/final.md", false), None);
        assert_eq!(d("m.pyc", false), Some(true));
        assert_eq!(d("m.pyx", false), None);
        assert_eq!(d("#hash", false), Some(true));
        assert_eq!(d("logs/a.txt", false), Some(true));
        assert_eq!(d("logs/sub/a.txt", false), None, "* does not cross folders");
        assert_eq!(d("src/main.rs", false), None);
    }

    #[test]
    fn globs() {
        assert!(glob("*", "anything"));
        assert!(glob("a*b*c", "aXXbYYc"));
        assert!(!glob("a*b*c", "aXXbYY"));
        assert!(glob("?.txt", "a.txt"));
        assert!(!glob("?.txt", "ab.txt"));
        assert!(glob("[a-c]x", "bx"));
        assert!(!glob("[!a-c]x", "bx"));
        assert!(glob("[!a-c]x", "dx"));
        assert!(glob("[x", "[x"), "an unclosed class is literal");
        assert!(glob("***", ""));
    }
}
