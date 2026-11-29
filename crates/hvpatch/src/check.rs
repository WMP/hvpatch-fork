//! `hvpatch check`: is this node able to take livepatches?

use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Serialize;

use crate::agent::Agent;
use crate::kernel::KernelOps;
use crate::repo::RepoError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Ok,
    Info,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize)]
pub struct Item {
    pub check: &'static str,
    pub level: Level,
    pub detail: String,
}

pub struct Checker<'a, K: KernelOps> {
    pub agent: &'a Agent<K>,
    /// Filesystem root for /boot, /proc, /sys (tests use a temp tree).
    pub root: PathBuf,
}

/// Kernel options a livepatch needs at runtime.
const REQUIRED: &[(&str, &str)] = &[
    ("CONFIG_LIVEPATCH", "livepatch core"),
    (
        "CONFIG_HAVE_RELIABLE_STACKTRACE",
        "per-task consistency model; without it transitions only finish at kernel exit",
    ),
    ("CONFIG_MODULES", "loadable modules"),
    ("CONFIG_KALLSYMS_ALL", "symbol lookup for livepatch relocations"),
];

/// EFI_GLOBAL_VARIABLE vendor GUID (UEFI spec), owner of SecureBoot.
pub const EFI_GLOBAL_VARIABLE_GUID: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";

fn secure_boot_var() -> String {
    format!("/sys/firmware/efi/efivars/SecureBoot-{EFI_GLOBAL_VARIABLE_GUID}")
}

impl<K: KernelOps> Checker<'_, K> {
    fn p(&self, rel: &str) -> PathBuf {
        self.root.join(rel.trim_start_matches('/'))
    }

    fn read(&self, rel: &str) -> Option<String> {
        std::fs::read_to_string(self.p(rel)).ok().map(|s| s.trim().to_owned())
    }

    pub fn run(&self) -> Vec<Item> {
        let mut out = Vec::new();
        let mut add = |check, level, detail: String| out.push(Item { check, level, detail });

        let release = match self.agent.kernel.release() {
            Ok(r) => r,
            Err(e) => {
                add("kernel", Level::Fail, format!("{e:#}"));
                return out;
            }
        };
        add("kernel", Level::Info, release.clone());

        match self.agent.kernel.build_id() {
            Ok(Some(id)) => add("build-id", Level::Ok, id),
            _ => add(
                "build-id",
                Level::Warn,
                "kernel build-id not readable from /sys/kernel/notes; manifests bound to a build-id will be rejected"
                    .into(),
            ),
        }

        match self.read(&format!("/boot/config-{release}")) {
            Some(cfg) => {
                let set = |k: &str| cfg.lines().any(|l| l == format!("{k}=y"));
                for (k, why) in REQUIRED {
                    if set(k) {
                        add("kernel-config", Level::Ok, format!("{k}=y"));
                    } else {
                        add("kernel-config", Level::Fail, format!("{k} is not set ({why})"));
                    }
                }
                if set("CONFIG_DYNAMIC_FTRACE_WITH_ARGS") || set("CONFIG_DYNAMIC_FTRACE_WITH_REGS") {
                    add("kernel-config", Level::Ok, "ftrace with args/regs".into());
                } else {
                    add(
                        "kernel-config",
                        Level::Fail,
                        "neither CONFIG_DYNAMIC_FTRACE_WITH_ARGS nor _WITH_REGS is set".into(),
                    );
                }
                if set("CONFIG_MODULE_SIG_FORCE") {
                    add(
                        "kernel-config",
                        Level::Info,
                        "CONFIG_MODULE_SIG_FORCE=y: modules must be signed with a trusted key".into(),
                    );
                }
            }
            None => add(
                "kernel-config",
                Level::Warn,
                format!("/boot/config-{release} not found; cannot check kernel options"),
            ),
        }

        if self.p("/sys/kernel/livepatch").is_dir() {
            add("livepatch-sysfs", Level::Ok, "/sys/kernel/livepatch present".into());
        } else {
            add("livepatch-sysfs", Level::Fail, "/sys/kernel/livepatch missing".into());
        }
        match self.read("/proc/sys/kernel/ftrace_enabled").as_deref() {
            Some("0") => {
                add("ftrace", Level::Fail, "kernel.ftrace_enabled=0: livepatches cannot redirect functions".into())
            }
            Some(_) => add("ftrace", Level::Ok, "ftrace enabled".into()),
            None => add("ftrace", Level::Warn, "kernel.ftrace_enabled not readable".into()),
        }
        if self.read("/proc/sys/kernel/modules_disabled").as_deref() == Some("1") {
            add("modules", Level::Fail, "kernel.modules_disabled=1: no module can be loaded until reboot".into());
        }

        // efivarfs: 4 bytes of attributes, then the value (1 = enabled).
        let secure_boot = std::fs::read(self.p(&secure_boot_var())).ok().and_then(|b| b.get(4).copied()) == Some(1);
        add("secure-boot", Level::Info, if secure_boot { "enabled" } else { "disabled or not EFI" }.into());
        if let Some(l) = self.read("/sys/kernel/security/lockdown") {
            add("lockdown", Level::Info, l);
        }
        if secure_boot {
            out.extend(self.check_mok());
        }

        let mut add = |check, level, detail: String| out.push(Item { check, level, detail });
        let keys: Vec<_> = self.agent.trust.keys().map(|k| format!("{} ({})", k.name, k.key_id)).collect();
        if keys.is_empty() {
            add("trusted-keys", Level::Fail, format!("no keys in {}", self.agent.cfg.trusted_keys_dir.display()));
        } else {
            add("trusted-keys", Level::Ok, keys.join(", "));
        }

        match &self.agent.repo {
            None => add("repository", Level::Fail, "no repository configured".into()),
            Some(r) => {
                let rel = format!("v1/{release}/{}/manifest.json", self.agent.cfg.ring);
                match r.get(&rel, 1 << 20) {
                    Ok(_) => add("repository", Level::Ok, format!("{} has a manifest for this kernel", r.describe())),
                    Err(RepoError::NotFound(_)) => add(
                        "repository",
                        Level::Warn,
                        format!(
                            "{} is reachable but has no manifest for {release} in ring {}",
                            r.describe(),
                            self.agent.cfg.ring
                        ),
                    ),
                    Err(RepoError::Other(e)) => add("repository", Level::Fail, format!("{}: {e:#}", r.describe())),
                }
            }
        }

        if let Ok(patches) = self.agent.kernel.livepatches() {
            for p in patches.iter().filter(|p| !klp_core::naming::is_ours(&p.name)) {
                add(
                    "foreign-livepatch",
                    Level::Warn,
                    format!("{} is loaded and would be replaced by atomic replace", p.name),
                );
            }
        }
        if let Ok(mods) = self.agent.kernel.modules() {
            let lp: Vec<_> = self.agent.kernel.livepatches().unwrap_or_default();
            for m in mods.iter().filter(|m| m.is_livepatch() && m.refcnt > 0 && !lp.iter().any(|p| p.name == m.name)) {
                add(
                    "forced-patch",
                    Level::Fail,
                    format!("{} looks like a force-transitioned livepatch; reboot before loading more", m.name),
                );
            }
        }

        for f in ["/sys/kernel/tracing/kprobe_events", "/sys/kernel/debug/tracing/kprobe_events"] {
            if let Some(ev) = self.read(f) {
                let n = ev.lines().filter(|l| !l.trim().is_empty()).count();
                if n > 0 {
                    add(
                        "tracing",
                        Level::Warn,
                        format!(
                            "{n} kprobe event(s) defined; kretprobes on patched functions conflict with livepatches \
                         and kprobes in replaced functions stop firing"
                        ),
                    );
                }
                break;
            }
        }
        out
    }

    /// Does the running kernel hold a key with this id? `None`: cannot tell
    /// (unreadable, or no asymmetric key visible, as for non-root readers).
    fn kernel_has_key(&self, id: &[u8]) -> Option<bool> {
        let text = std::fs::read_to_string(self.p("/proc/keys")).ok()?;
        let needle = format!(": {}: ", hex::encode(id));
        let mut lines = text.lines().filter(|l| l.split_whitespace().nth(7) == Some("asymmetri")).peekable();
        lines.peek()?;
        Some(lines.any(|l| l.contains(&needle)))
    }

    fn check_mok(&self) -> Vec<Item> {
        let item = |level, detail: String| Item { check: "mok", level, detail };
        let Some(cert) = &self.agent.cfg.module_cert else {
            return vec![item(Level::Warn, "Secure Boot is on, but no module_cert is configured".into())];
        };
        if !cert.exists() {
            return vec![item(Level::Fail, format!("module certificate {} not found", cert.display()))];
        }
        let Some(id) = std::fs::read(cert).ok().and_then(|d| cert_key_id(&d)) else {
            return vec![item(Level::Fail, format!("{} is not a DER X.509 certificate", cert.display()))];
        };
        let kernel = self.kernel_has_key(&id);
        // mokutil only for what the kernel cannot show: pending, blocked.
        let mok = if kernel == Some(true) { None } else { mok_state(cert) };
        let (level, detail) = mok_verdict(cert, kernel, mok);
        vec![item(level, detail)]
    }
}

/// Key id as the kernel prints it in `/proc/keys`: the subjectKeyIdentifier,
/// else the serial number.
pub fn cert_key_id(der: &[u8]) -> Option<Vec<u8>> {
    use x509_cert::Certificate;
    use x509_cert::der::Decode;
    use x509_cert::ext::pkix::SubjectKeyIdentifier;
    let cert = Certificate::from_der(der).ok()?;
    if let Some((_, skid)) = cert.tbs_certificate().get_extension::<SubjectKeyIdentifier>().ok()? {
        return Some(skid.0.as_bytes().to_vec());
    }
    // The kernel uses the raw DER INTEGER content, with the leading 0x00 that
    // keeps it positive; `as_bytes` strips it.
    let serial = cert.tbs_certificate().serial_number().as_bytes();
    let mut id = Vec::new();
    if serial.first().is_some_and(|b| b & 0x80 != 0) {
        id.push(0);
    }
    id.extend_from_slice(serial);
    Some(id)
}

/// The decision of `check_mok`, free of I/O.
pub fn mok_verdict(cert: &Path, kernel: Option<bool>, mok: Option<MokState>) -> (Level, String) {
    let c = cert.display();
    match (kernel, mok) {
        (Some(true), _) => {
            (Level::Ok, format!("{c} is trusted by the running kernel (MOK, UEFI db or built-in keyring)"))
        }
        (None, Some(MokState::Enrolled)) => (Level::Ok, format!("{c} is enrolled (MOK)")),
        (None, Some(MokState::InDb)) => (
            Level::Ok,
            format!(
                "{c} is in the UEFI db; needs a kernel that checks modules against the platform keyring \
                 (the Proxmox kernels do)"
            ),
        ),
        (_, Some(MokState::Pending)) => (
            Level::Warn,
            format!(
                "{c} enrollment is pending: confirm it in MokManager on the next boot (console or BMC); \
                 until then the kernel rejects the modules"
            ),
        ),
        (_, Some(MokState::Blocked(x))) => {
            (Level::Fail, format!("{c} is blocked in {x}; the kernel rejects modules signed with it"))
        }
        (Some(false), Some(MokState::Enrolled | MokState::InDb)) => (
            Level::Warn,
            format!(
                "{c} is enrolled (MOK / in the UEFI db) but the running kernel has not loaded it; \
                 reboot and run `hvpatch check` again"
            ),
        ),
        (Some(false), Some(MokState::NotEnrolled) | None) | (None, Some(MokState::NotEnrolled)) => (
            Level::Fail,
            format!(
                "{c} is not trusted by the running kernel; the kernel will reject the modules. \
                 Run `hvpatch mok enroll` and confirm in MokManager on the next boot, or, without shim, \
                 enroll it into the UEFI db (docs/key-management.md)"
            ),
        ),
        (None, None) => (
            Level::Warn,
            "cannot read the kernel keyrings (run as root) and mokutil is not available; \
             cannot check the module certificate"
                .into(),
        ),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MokState {
    Enrolled,
    /// In the UEFI db (mokutil reports it, but can miss some entries).
    InDb,
    /// Imported with `mokutil --import`, waiting for confirmation in
    /// MokManager on the next boot.
    Pending,
    /// In dbx or MokListX.
    Blocked(&'static str),
    NotEnrolled,
}

/// Interpret `mokutil --test-key` output.
pub fn parse_mok_test_key(text: &str) -> MokState {
    if text.contains("already in db") {
        MokState::InDb
    } else if text.contains("already enrolled") {
        MokState::Enrolled
    } else if text.contains("already in the enrollment request") {
        MokState::Pending
    } else if text.contains("blocked in dbx") {
        MokState::Blocked("dbx")
    } else if text.contains("blocked in MokListX") {
        MokState::Blocked("MokListX")
    } else {
        MokState::NotEnrolled
    }
}

/// `None` if mokutil is not available.
pub fn mok_state(cert: &Path) -> Option<MokState> {
    let out = Command::new("mokutil").arg("--test-key").arg(cert).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout) + String::from_utf8_lossy(&out.stderr);
    Some(parse_mok_test_key(&text))
}

pub fn worst(items: &[Item]) -> Level {
    items.iter().map(|i| i.level).max().unwrap_or(Level::Ok)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::fake::FakeKernel;
    use klp_core::sig::TrustStore;

    fn checker_items(root: &Path, cert: Option<PathBuf>) -> Vec<Item> {
        let cfg = Config { module_cert: cert, repository: String::new(), ..Default::default() };
        let agent = Agent::new(cfg, FakeKernel::new("7.3.5-1-pve"), None, TrustStore::default());
        Checker { agent: &agent, root: root.to_path_buf() }.run()
    }

    const MODULE_CERT: &[u8] = include_bytes!("../../../project-keys/module-cert.der");
    const MODULE_KEY_ID: &str = "7af88adb4fcbe96005015c36ca96aa322d2820ff";

    #[test]
    fn key_id_from_skid_serial_and_garbage() {
        assert_eq!(hex::encode(cert_key_id(MODULE_CERT).unwrap()), MODULE_KEY_ID);
        // No SKID: the kernel's regdb certificate (net/wireless/certs/sforshee.hex),
        // shown in /proc/keys as "sforshee: 00b28ddf47aef9cea7"; serial B28DDF47AEF9CEA7.
        let no_skid = include_bytes!("../testdata/sforshee.der");
        assert_eq!(hex::encode(cert_key_id(no_skid).unwrap()), "00b28ddf47aef9cea7");
        assert_eq!(cert_key_id(&MODULE_CERT[..MODULE_CERT.len() / 2]), None);
        assert_eq!(cert_key_id(&[0x13, 0x37, 0xff, 0x00, 0x42]), None);
        assert_eq!(cert_key_id(&[]), None);
    }

    #[test]
    fn mok_verdict_table() {
        let c = Path::new("/c.der");
        let v = |k, m| mok_verdict(c, k, m);
        let has = |(l, d): (Level, String), level, phrase: &str| {
            assert_eq!(l, level, "{d}");
            assert!(d.contains(phrase), "{d}");
        };
        has(v(Some(true), None), Level::Ok, "trusted by the running kernel");
        has(v(Some(false), Some(MokState::Pending)), Level::Warn, "pending");
        has(v(Some(false), Some(MokState::Blocked("dbx"))), Level::Fail, "blocked in dbx");
        has(v(Some(false), Some(MokState::Enrolled)), Level::Warn, "has not loaded it");
        has(v(Some(false), Some(MokState::InDb)), Level::Warn, "has not loaded it");
        has(v(Some(false), Some(MokState::NotEnrolled)), Level::Fail, "not trusted");
        has(v(Some(false), None), Level::Fail, "not trusted");
        has(v(None, Some(MokState::Enrolled)), Level::Ok, "enrolled (MOK)");
        has(v(None, Some(MokState::InDb)), Level::Ok, "UEFI db");
        has(v(None, Some(MokState::Pending)), Level::Warn, "pending");
        has(v(None, Some(MokState::Blocked("MokListX"))), Level::Fail, "blocked in MokListX");
        has(v(None, Some(MokState::NotEnrolled)), Level::Fail, "not trusted");
        has(v(None, None), Level::Warn, "mokutil is not available");
    }

    #[test]
    fn kernel_keys_decide_the_mok_check() {
        let t = tempfile::tempdir().unwrap();
        let var = t.path().join("sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c");
        std::fs::create_dir_all(var.parent().unwrap()).unwrap();
        std::fs::write(&var, [0x06, 0x00, 0x00, 0x00, 0x01]).unwrap();
        let cert = t.path().join("module-cert.der");
        std::fs::write(&cert, MODULE_CERT).unwrap();
        std::fs::create_dir_all(t.path().join("proc")).unwrap();
        std::fs::write(
            t.path().join("proc/keys"),
            "1c0fa4c7 I------     1 perm 1f030000     0     0 keyring   .platform: 2\n\
             2a1b3c4d I------     1 perm 1f030000     0     0 asymmetri Other: Kernel key: 0123456789abcdef0123456789abcdef01234567: X509.rsa 01234567 []\n\
             3b2c4d5e I------     1 perm 1f030000     0     0 asymmetri Prepaid-Host: hvpatch module signing: 7af88adb4fcbe96005015c36ca96aa322d2820ff: X509.rsa 2d2820ff []\n",
        )
        .unwrap();
        let items = checker_items(t.path(), Some(cert));
        let mok = items.iter().find(|i| i.check == "mok").unwrap();
        assert_eq!(mok.level, Level::Ok, "{}", mok.detail);
    }

    #[test]
    fn kernel_has_key_outcomes() {
        let t = tempfile::tempdir().unwrap();
        let agent = Agent::new(Config::default(), FakeKernel::new("7.3.5-1-pve"), None, TrustStore::default());
        let checker = Checker { agent: &agent, root: t.path().to_path_buf() };
        let id = hex::decode(MODULE_KEY_ID).unwrap();
        assert_eq!(checker.kernel_has_key(&id), None, "no /proc/keys");
        std::fs::create_dir_all(t.path().join("proc")).unwrap();
        let keys = t.path().join("proc/keys");
        // What a non-root reader sees: no asymmetric key at all.
        std::fs::write(&keys, "1c0fa4c7 I------     1 perm 3f010000  1000  1000 keyring   _ses: 1\n").unwrap();
        assert_eq!(checker.kernel_has_key(&id), None);
        std::fs::write(
            &keys,
            // Lines as printed by a 6.x kernel, including a key without SKID.
            "1877e4b8 I------     1 perm 1f030000     0     0 asymmetri sforshee: 00b28ddf47aef9cea7: X509.rsa []\n\
             36993fbc I------     1 perm 1f010000     0     0 asymmetri Microsoft UEFI CA 2023: 81aa6b3244c935bce0d6628af39827421e32497d: X509.rsa 1e32497d []\n",
        )
        .unwrap();
        assert_eq!(checker.kernel_has_key(&id), Some(false));
        assert_eq!(checker.kernel_has_key(&hex::decode("00b28ddf47aef9cea7").unwrap()), Some(true));
    }

    #[test]
    fn mokutil_test_key_output() {
        let f = "/etc/hvpatch/module-cert.der";
        for (text, state) in [
            ("is already in db", MokState::InDb),
            ("is already enrolled", MokState::Enrolled),
            ("is already in the enrollment request", MokState::Pending),
            ("is blocked in dbx", MokState::Blocked("dbx")),
            ("is blocked in MokListX", MokState::Blocked("MokListX")),
            ("is not enrolled", MokState::NotEnrolled),
        ] {
            assert_eq!(parse_mok_test_key(&format!("{f} {text}\n")), state);
        }
    }

    #[test]
    fn detects_secure_boot_from_the_real_efivar_and_requires_mok() {
        let t = tempfile::tempdir().unwrap();
        let var = t.path().join("sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c");
        std::fs::create_dir_all(var.parent().unwrap()).unwrap();
        // Bytes as read from a Secure Boot host: attributes 0x06, value 1.
        std::fs::write(&var, [0x06, 0x00, 0x00, 0x00, 0x01]).unwrap();

        let items = checker_items(t.path(), Some(t.path().join("missing-cert.der")));
        let sb = items.iter().find(|i| i.check == "secure-boot").unwrap();
        assert_eq!(sb.detail, "enabled");
        let mok = items.iter().find(|i| i.check == "mok").expect("MOK is checked when Secure Boot is on");
        assert_eq!(mok.level, Level::Fail);

        std::fs::write(&var, [0x06, 0x00, 0x00, 0x00, 0x00]).unwrap();
        let items = checker_items(t.path(), None);
        assert_eq!(items.iter().find(|i| i.check == "secure-boot").unwrap().detail, "disabled or not EFI");
        assert!(!items.iter().any(|i| i.check == "mok"));
    }
}
