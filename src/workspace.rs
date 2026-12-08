use anyhow::{Context, Result, ensure};
use rustix::fs::{Dir, Mode, OFlags, open, openat};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{self, BufRead, BufReader, Read, Write},
    os::fd::AsFd,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, PermissionsExt},
    },
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
};

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct GitOptions {
    pub mode: GitMode,
    pub include_untracked: Vec<PathBuf>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum GitMode {
    #[default]
    Head,
    Worktree,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Project {
    pub path: PathBuf,
    pub git: Option<GitOptions>,
}

pub(crate) fn bind_mount_path<'a>(path: &'a Path, purpose: &str) -> Result<&'a str> {
    let path = path
        .to_str()
        .with_context(|| format!("{purpose} must be UTF-8 for the runtime"))?;
    ensure!(
        !path.contains([',', '"', '\n', '\r']),
        "unsupported character in {purpose}"
    );
    Ok(path)
}

impl Project {
    pub fn new(path: PathBuf, git: Option<GitOptions>) -> Result<Self> {
        let is_git = match path.join(".git").symlink_metadata() {
            Ok(entry) => {
                ensure!(
                    entry.is_dir(),
                    "Git source must have a .git directory inside {}; linked worktrees are unsupported",
                    path.display()
                );
                true
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => return Err(error.into()),
        };
        ensure!(
            is_git || git.is_none(),
            "git options require a Git repository root: {}",
            path.display()
        );
        let git = is_git.then(|| git.unwrap_or_default());
        if let Some(git) = &git {
            bind_mount_path(&path, "Git source path")?;
            ensure!(
                git.mode == GitMode::Worktree || git.include_untracked.is_empty(),
                "includeUntracked requires git.mode: worktree"
            );
            for entry in &git.include_untracked {
                relative(entry)?;
            }
        }
        Ok(Self { path, git })
    }

    pub fn import_policy(&self) -> String {
        self.import_fingerprint(true)
    }

    pub fn matches_import_policy(&self, saved: &str) -> bool {
        saved == self.import_policy() || saved == self.import_fingerprint(false)
    }

    fn import_fingerprint(&self, normalize: bool) -> String {
        let paths: Vec<_> = self
            .git
            .iter()
            .flat_map(|git| git.include_untracked.iter())
            .map(|path| {
                if normalize {
                    path.components().collect::<PathBuf>()
                } else {
                    path.clone()
                }
            })
            .collect();
        let mut paths: Vec<_> = paths
            .iter()
            .map(|path| path.as_os_str().as_bytes())
            .collect();
        paths.sort_unstable();
        paths.dedup();
        paths.insert(0, self.source_mode().as_bytes());
        crate::inventory::fingerprint(&paths)
    }

    pub fn source_mode(&self) -> &'static str {
        match self.git.as_ref().map(|git| git.mode) {
            Some(GitMode::Head) => "Git HEAD",
            Some(GitMode::Worktree) => "Git worktree",
            None => "directory",
        }
    }

    pub fn seed(&self, target: &Path) -> Result<()> {
        let result = match &self.git {
            Some(options) if options.mode == GitMode::Head => export_head(&self.path, target),
            Some(options) => export_worktree(&self.path, target, &options.include_untracked),
            None => copy_project(&self.path, target),
        };
        result.with_context(|| {
            format!(
                "seeding workspace from {} ({})",
                self.path.display(),
                self.source_mode()
            )
        })
    }
}

fn git(root: &Path) -> Command {
    let mut command = Command::new("git");
    for (name, _) in std::env::vars_os() {
        if name.as_encoded_bytes().starts_with(b"GIT_") {
            command.env_remove(name);
        }
    }
    command
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_ALLOW_PROTOCOL", "")
        .args([
            "--no-optional-locks",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "protocol.allow=never",
            "-C",
        ])
        .arg(root);
    command
}

pub const GIT_IMAGE: &str = "localhost/saac-git:0.1.4";
pub const GIT_BROKER_IMAGE: &str = "localhost/saac-git-mynofy:0.1.4";

pub(crate) fn require_host_git() -> Result<()> {
    let context = "gitRepository: true needs a working git executable in the host PATH to initialize a new workspace";
    let output = saac::process_output::read_command_output_filtered(
        git(Path::new(".")).arg("--version"),
        std::time::Duration::from_secs(5),
        Some(4096),
        Some(4096),
        None,
    )
    .context(context)?;
    ensure!(
        output.status.success() && output.stdout.starts_with(b"git version "),
        "{context}"
    );
    Ok(())
}

pub fn init_repository(workspace: &Path, metadata: &Path) -> Result<()> {
    for args in [
        &["init", "-q", "--template="][..],
        &["symbolic-ref", "HEAD", "refs/heads/main"],
        &["config", "--local", "user.name", "SAAC Agent"],
        &["config", "--local", "user.email", "agent@saac.invalid"],
        &["add", "--force", "--all"],
        &[
            "-c",
            "commit.gpgSign=false",
            "commit",
            "-qm",
            "SAAC workspace baseline",
            "--allow-empty",
        ],
    ] {
        let output = git(workspace)
            .stdin(Stdio::inherit())
            .env("GIT_ATTR_NOSYSTEM", "1")
            .args(args)
            .output()
            .context("initializing private Git repository")?;
        ensure!(
            output.status.success(),
            "private Git setup ({}) failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    fs::rename(workspace.join(".git"), metadata).context("separating private Git metadata")?;
    Ok(())
}

fn read_git(root: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let output = git(root).args(args).output().context("running Git")?;
    ensure!(
        output.status.success(),
        "git {}: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(output.stdout)
}

fn relative(path: &Path) -> Result<()> {
    ensure!(!path.as_os_str().is_empty() && path.components().all(|component|
        matches!(component, Component::Normal(name) if !name.as_encoded_bytes().eq_ignore_ascii_case(b".git"))),
        "invalid workspace path: {}", path.display());
    Ok(())
}

fn records(output: &[u8]) -> impl Iterator<Item = &[u8]> {
    output
        .split(|byte| *byte == 0)
        .filter(|item| !item.is_empty())
}

fn entry(record: &[u8]) -> Result<(&str, &Path)> {
    let tab = record
        .iter()
        .position(|byte| *byte == b'\t')
        .context("invalid Git record")?;
    let path = Path::new(OsStr::from_bytes(&record[tab + 1..]));
    relative(path)?;
    Ok((std::str::from_utf8(&record[..tab])?, path))
}

fn write_permissions(path: &Path, executable: bool) -> Result<()> {
    fs::set_permissions(
        path,
        fs::Permissions::from_mode(if executable { 0o755 } else { 0o644 }),
    )?;
    Ok(())
}

fn export_head(root: &Path, target: &Path) -> Result<()> {
    let tree = read_git(root, &["ls-tree", "-r", "-z", "--full-tree", "HEAD"])?;
    fs::create_dir(target)?;
    let mut child = git(root)
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("starting Git blob reader")?;
    let mut input = child.stdin.take().context("missing Git stdin")?;
    let mut output = BufReader::new(child.stdout.take().context("missing Git stdout")?);
    let result = (|| {
        for record in records(&tree) {
            let (fields, path) = entry(record)?;
            let fields: Vec<_> = fields.split_whitespace().collect();
            let [mode @ ("100644" | "100755"), "blob", object] = fields.as_slice() else {
                anyhow::bail!(
                    "unsupported Git entry (symlink or submodule): {}",
                    path.display()
                );
            };
            writeln!(input, "{object}")?;
            let mut header = String::new();
            output.read_line(&mut header)?;
            let parts: Vec<_> = header.split_whitespace().collect();
            let [returned, "blob", size] = parts.as_slice() else {
                anyhow::bail!("cannot read Git blob for {}", path.display());
            };
            ensure!(returned == object, "unexpected Git object ID");
            let size = size.parse::<u64>()?;
            let dest = target.join(path);
            fs::create_dir_all(dest.parent().context("missing destination directory")?)?;
            let mut file = File::create(&dest)?;
            let copied = io::copy(&mut output.by_ref().take(size), &mut file)?;
            ensure!(copied == size, "truncated Git blob for {}", path.display());
            let mut separator = [0];
            output.read_exact(&mut separator)?;
            ensure!(separator == *b"\n", "invalid Git blob boundary");
            write_permissions(&dest, *mode == "100755")?;
        }
        Ok(())
    })();
    drop(input);
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    result?;
    ensure!(status.success(), "Git blob reader failed");
    Ok(())
}

fn export_worktree(root: &Path, target: &Path, include: &[PathBuf]) -> Result<()> {
    let index = read_git(root, &["ls-files", "--stage", "-z"])?;
    let deleted = read_git(root, &["ls-files", "--deleted", "-z"])?;
    let deleted: BTreeSet<&[u8]> = records(&deleted).collect();
    let mut paths: BTreeMap<OsString, bool> = BTreeMap::new();
    for record in records(&index) {
        let (fields, path) = entry(record)?;
        let fields: Vec<_> = fields.split_whitespace().collect();
        ensure!(
            matches!(fields.as_slice(), [_, _, "0"]),
            "unsupported Git index entry (unmerged path): {}",
            path.display()
        );
        if deleted.contains(path.as_os_str().as_bytes()) {
            continue;
        }
        ensure!(
            matches!(fields[0], "100644" | "100755" | "120000"),
            "unsupported Git index entry (submodule or unsupported mode): {}",
            path.display()
        );
        paths.insert(path.as_os_str().to_owned(), true);
    }
    if !include.is_empty() {
        let others = read_git(root, &["ls-files", "--others", "--exclude-standard", "-z"])?;
        let allowed: BTreeSet<&Path> = include.iter().map(PathBuf::as_path).collect();
        let mut matched = BTreeSet::new();
        for record in records(&others) {
            let path = Path::new(OsStr::from_bytes(record));
            let mut selected = false;
            for prefix in path.ancestors() {
                if let Some(&root) = allowed.get(prefix) {
                    matched.insert(root);
                    selected = true;
                }
            }
            if selected {
                relative(path)?;
                paths.insert(path.as_os_str().to_owned(), false);
            }
        }
        if let Some(missing) = include
            .iter()
            .find(|path| !matched.contains(path.as_path()))
        {
            anyhow::bail!("no untracked file matches {}", missing.display());
        }
    }
    fs::create_dir(target)?;
    for (name, tracked) in paths {
        let path = Path::new(&name);
        copy_worktree_path(root, target, path, tracked)?;
    }
    Ok(())
}

fn copy_worktree_path(root: &Path, target: &Path, path: &Path, tracked: bool) -> Result<()> {
    let mut directory = open(
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let mut parts = path.components().peekable();
    while let Some(part) = parts.next() {
        let parent = parts.peek().is_some();
        let flags = OFlags::RDONLY
            | OFlags::NOFOLLOW
            | OFlags::NONBLOCK
            | OFlags::CLOEXEC
            | if parent {
                OFlags::DIRECTORY
            } else {
                OFlags::empty()
            };
        let entry = match openat(&directory, part.as_os_str(), flags, Mode::empty()) {
            Ok(entry) => entry,
            Err(error) if error == rustix::io::Errno::NOENT => return Ok(()),
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("opening workspace entry {}", path.display()));
            }
        };
        if parent {
            directory = entry;
        } else {
            let mut file = File::from(entry);
            let metadata = file.metadata()?;
            // Git can omit file-to-directory replacements from ls-files --deleted.
            // The old tracked file is gone; children are selected separately.
            if tracked && metadata.is_dir() {
                return Ok(());
            }
            ensure!(
                metadata.is_file(),
                "unsupported workspace entry: {}",
                path.display()
            );
            let dest = target.join(path);
            fs::create_dir_all(dest.parent().context("missing destination directory")?)?;
            copy_regular_file(&mut file, &mut File::create(&dest)?)?;
            write_permissions(&dest, metadata.permissions().mode() & 0o111 != 0)?;
        }
    }
    Ok(())
}

pub fn copy_project(source: &Path, target: &Path) -> Result<()> {
    let source = open(
        source,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    copy_project_descriptor(&source.into(), target, false)
}

fn copy_regular_file(source: &mut File, destination: &mut File) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    if rustix::fs::ioctl_ficlone(&*destination, &*source).is_ok() {
        return Ok(());
    }
    io::copy(source, destination)?;
    Ok(())
}

const SKILL_BYTES: u64 = 64 * 1024 * 1024;
const SKILL_ENTRIES: usize = 4096;

pub fn verify_skill_tree(source: &File) -> Result<()> {
    copy_directory(source, None, None, &mut Some((SKILL_BYTES, SKILL_ENTRIES)))
}

fn file_identity(metadata: &fs::Metadata) -> (u64, u64) {
    (metadata.dev(), metadata.ino())
}

pub fn copy_project_descriptor(source: &File, target: &Path, skill: bool) -> Result<()> {
    let source_identity = file_identity(&source.metadata()?);
    let parent = target
        .parent()
        .context("missing copy destination parent")?
        .canonicalize()?;
    for ancestor in parent.ancestors() {
        ensure!(
            file_identity(&fs::metadata(ancestor)?) != source_identity,
            "copy destination lies inside its source tree"
        );
    }
    fs::create_dir(target)?;
    let destination = file_identity(&fs::metadata(target)?);
    let mut budget = skill.then_some((SKILL_BYTES, SKILL_ENTRIES));
    copy_directory(source, Some(target), Some(destination), &mut budget)
}

fn copy_directory(
    source: &impl AsFd,
    target: Option<&Path>,
    output_root: Option<(u64, u64)>,
    budget: &mut Option<(u64, usize)>,
) -> Result<()> {
    if let Some(target) = target {
        fs::set_permissions(target, fs::Permissions::from_mode(0o755))?;
    }
    for entry in Dir::read_from(source)? {
        let entry = entry?;
        let bytes = entry.file_name().to_bytes();
        if matches!(bytes, b"." | b"..") {
            continue;
        }
        ensure!(
            !bytes.eq_ignore_ascii_case(b".git"),
            "nested Git metadata in project source"
        );
        if let Some((_, entries)) = budget {
            *entries = entries
                .checked_sub(1)
                .context("skill tree exceeds 4096 entries")?;
        }
        let name = OsStr::from_bytes(bytes);
        let descriptor = openat(
            source,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("opening project entry {name:?}"))?;
        let mut file = File::from(descriptor);
        let metadata = file.metadata()?;
        let destination = target.map(|root| root.join(name));
        if metadata.is_dir() {
            ensure!(
                output_root != Some(file_identity(&metadata)),
                "copy encountered its own destination"
            );
            if let Some(destination) = &destination {
                fs::create_dir(destination)?;
            }
            copy_directory(&file, destination.as_deref(), output_root, budget)?;
        } else {
            ensure!(metadata.is_file(), "unsupported project entry: {name:?}");
            if let Some((bytes, _)) = budget {
                ensure!(metadata.len() <= *bytes, "skill tree exceeds 64 MiB");
                let consumed = if let Some(destination) = &destination {
                    io::copy(&mut file.take(*bytes + 1), &mut File::create(destination)?)?
                } else {
                    metadata.len()
                };
                *bytes = bytes
                    .checked_sub(consumed)
                    .context("skill tree exceeds 64 MiB")?;
            } else if let Some(destination) = &destination {
                copy_regular_file(&mut file, &mut File::create(destination)?)?;
            }
            if let Some(destination) = destination {
                write_permissions(&destination, metadata.permissions().mode() & 0o111 != 0)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_policy_normalizes_equivalent_paths_and_accepts_legacy_fingerprint() {
        let project = |path: &str| Project {
            path: "project".into(),
            git: Some(GitOptions {
                mode: GitMode::Worktree,
                include_untracked: vec![path.into()],
            }),
        };
        let old = project("module/extra");
        let new = project("module//extra/");
        assert_eq!(old.import_policy(), new.import_policy());
        assert!(new.matches_import_policy(&old.import_fingerprint(false)));
        assert!(new.matches_import_policy(&new.import_fingerprint(false)));
        assert!(!new.matches_import_policy(&project("other").import_policy()));
    }

    #[test]
    fn native_copy_refuses_a_destination_inside_the_open_source() -> Result<()> {
        let source = tempfile::tempdir()?;
        let staging = source.path().join("staging");
        fs::create_dir(&staging)?;
        let destination = staging.join("seed");
        let error =
            copy_project_descriptor(&File::open(source.path())?, &destination, false).unwrap_err();
        assert!(error.to_string().contains("inside its source tree"));
        assert!(!destination.exists());
        Ok(())
    }

    #[test]
    fn host_git_disables_external_hooks_and_transports() {
        let command = git(Path::new("."));
        let args: Vec<_> = command.get_args().collect();
        for setting in ["core.fsmonitor=false", "core.hooksPath=/dev/null"] {
            assert!(args.windows(2).any(|pair| pair == ["-c", setting]));
        }
        assert!(command.get_envs().any(|(name, value)| {
            name == "GIT_ALLOW_PROTOCOL" && value == Some(OsStr::new(""))
        }));
    }

    #[test]
    fn linked_worktree_sources_are_rejected_before_export() -> Result<()> {
        let source = tempfile::tempdir()?;
        fs::write(
            source.path().join(".git"),
            "gitdir: /outside/test-metadata\n",
        )?;
        let error = Project::new(source.path().to_owned(), None).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("linked worktrees are unsupported")
        );
        Ok(())
    }

    #[test]
    fn directory_copy_rejects_symlink_entries() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let source = fixture.path().join("source");
        let outside = fixture.path().join("outside");
        fs::create_dir(&source)?;
        fs::create_dir(&outside)?;
        fs::write(outside.join("sentinel"), "outside source")?;
        for (index, link_target) in [outside.clone(), outside.join("sentinel")]
            .iter()
            .enumerate()
        {
            let link = source.join("link");
            std::os::unix::fs::symlink(link_target, &link)?;
            let destination = fixture.path().join(format!("copy-{index}"));
            assert!(copy_project(&source, &destination).is_err());
            assert!(!destination.join("link").exists());
            fs::remove_file(link)?;
        }
        Ok(())
    }

    fn repository(root: &Path) -> Result<()> {
        fs::create_dir(root)?;
        read_git(root, &["init", "-q", "--template="])?;
        fs::write(root.join("note.txt"), "committed\n")?;
        fs::write(root.join("deleted.txt"), "tracked\n")?;
        fs::write(root.join(".gitattributes"), "deleted.txt export-ignore\n")?;
        read_git(root, &["add", "."])?;
        read_git(
            root,
            &[
                "-c",
                "user.name=SAAC",
                "-c",
                "user.email=saac@example.invalid",
                "-c",
                "commit.gpgSign=false",
                "-c",
                "core.hooksPath=/dev/null",
                "commit",
                "-qm",
                "baseline",
            ],
        )?;
        Ok(())
    }

    #[test]
    fn exports_head_and_worktree_without_mutating_host_repository() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("repo");
        repository(&root)?;
        fs::write(root.join("note.txt"), "staged\n")?;
        read_git(&root, &["add", "note.txt"])?;
        fs::write(root.join("note.txt"), "working\n")?;
        fs::remove_file(root.join("deleted.txt"))?;
        fs::write(root.join("included.txt"), "included\n")?;
        fs::write(root.join("excluded.txt"), "excluded\n")?;
        fs::create_dir_all(root.join(".git/info"))?;
        fs::write(root.join(".git/info/exclude"), "*.ignored\n")?;
        fs::create_dir(root.join("selected"))?;
        fs::write(root.join("selected/visible"), "included\n")?;
        fs::write(root.join("selected/key.ignored"), "ignored\n")?;
        let status = read_git(&root, &["status", "--porcelain=v1", "-z"])?;
        let index = fs::read(root.join(".git/index"))?;
        let commit = read_git(&root, &["rev-parse", "HEAD"])?;

        let head = temp.path().join("head");
        Project::new(root.clone(), None)?.seed(&head)?;
        assert_eq!(fs::read_to_string(head.join("note.txt"))?, "committed\n");
        assert_eq!(fs::read_to_string(head.join("deleted.txt"))?, "tracked\n");
        assert!(!head.join("included.txt").exists());
        assert!(!head.join(".git").exists());

        let worktree = temp.path().join("worktree");
        Project::new(
            root.clone(),
            Some(GitOptions {
                mode: GitMode::Worktree,
                include_untracked: vec!["included.txt".into(), "selected".into()],
            }),
        )?
        .seed(&worktree)?;
        assert_eq!(fs::read_to_string(worktree.join("note.txt"))?, "working\n");
        assert!(!worktree.join("deleted.txt").exists());
        assert!(!worktree.join("excluded.txt").exists());
        assert!(worktree.join("selected/visible").is_file());
        assert!(!worktree.join("selected/key.ignored").exists());
        assert!(!worktree.join(".git").exists());
        assert_eq!(
            fs::read_to_string(worktree.join("included.txt"))?,
            "included\n"
        );

        assert_eq!(
            read_git(&root, &["status", "--porcelain=v1", "-z"])?,
            status
        );
        assert_eq!(fs::read(root.join(".git/index"))?, index);
        assert_eq!(read_git(&root, &["rev-parse", "HEAD"])?, commit);
        assert_eq!(fs::read_to_string(root.join("note.txt"))?, "working\n");
        assert!(!root.join("deleted.txt").exists());
        Ok(())
    }

    #[test]
    fn worktree_allows_deleted_symlinks_and_rejects_present_symlinks() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("repo");
        repository(&root)?;
        let link = root.join("tracked-link");
        std::os::unix::fs::symlink("note.txt", &link)?;
        read_git(&root, &["add", "tracked-link"])?;
        assert!(export_worktree(&root, &temp.path().join("rejected"), &[]).is_err());
        fs::remove_file(&link)?;
        let target = temp.path().join("without-link");
        export_worktree(&root, &target, &[])?;
        assert!(!target.join("tracked-link").exists());
        assert!(target.join("note.txt").is_file());
        Ok(())
    }

    #[test]
    fn worktree_replaces_index_symlinks_with_current_regular_content() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("repo");
        repository(&root)?;
        for name in ["link-to-file", "link-to-dir"] {
            std::os::unix::fs::symlink("note.txt", root.join(name))?;
        }
        read_git(&root, &["add", "link-to-file", "link-to-dir"])?;
        let index = fs::read(root.join(".git/index"))?;
        fs::remove_file(root.join("link-to-file"))?;
        fs::write(root.join("link-to-file"), "replacement file")?;
        fs::remove_file(root.join("link-to-dir"))?;
        fs::create_dir(root.join("link-to-dir"))?;
        fs::write(root.join("link-to-dir/child"), "replacement child")?;

        let tracked = temp.path().join("tracked");
        export_worktree(&root, &tracked, &[])?;
        assert_eq!(
            fs::read_to_string(tracked.join("link-to-file"))?,
            "replacement file"
        );
        assert!(!tracked.join("link-to-dir").exists());
        let selected = temp.path().join("selected");
        export_worktree(&root, &selected, &["link-to-dir".into()])?;
        assert_eq!(
            fs::read_to_string(selected.join("link-to-dir/child"))?,
            "replacement child"
        );
        assert_eq!(fs::read(root.join(".git/index"))?, index);
        Ok(())
    }

    #[test]
    fn worktree_replacements_require_untracked_selection_in_both_directions() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("repo");
        repository(&root)?;
        fs::write(root.join("file-to-dir"), "tracked")?;
        fs::create_dir(root.join("dir-to-file"))?;
        fs::write(root.join("dir-to-file/old.txt"), "tracked")?;
        read_git(&root, &["add", "file-to-dir", "dir-to-file"])?;

        fs::remove_file(root.join("file-to-dir"))?;
        fs::create_dir(root.join("file-to-dir"))?;
        fs::write(root.join("file-to-dir/new.txt"), "new child")?;
        fs::remove_file(root.join("dir-to-file/old.txt"))?;
        fs::remove_dir(root.join("dir-to-file"))?;
        fs::write(root.join("dir-to-file"), "new file")?;

        let without = temp.path().join("tracked-only");
        export_worktree(&root, &without, &[])?;
        assert!(!without.join("file-to-dir").exists());
        assert!(!without.join("dir-to-file").exists());

        let with = temp.path().join("selected");
        export_worktree(&root, &with, &["file-to-dir".into(), "dir-to-file".into()])?;
        assert_eq!(
            fs::read_to_string(with.join("file-to-dir/new.txt"))?,
            "new child"
        );
        assert_eq!(fs::read_to_string(with.join("dir-to-file"))?, "new file");
        Ok(())
    }

    #[test]
    fn worktree_rejects_an_untracked_selection_filtered_out_by_repo_ignores() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("repo");
        repository(&root)?;
        fs::write(root.join(".gitignore"), "private.txt\n")?;
        fs::write(root.join("private.txt"), "fixture")?;
        let target = temp.path().join("export");
        let error = export_worktree(&root, &target, &["private.txt".into()]).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("no untracked file matches private.txt")
        );
        assert!(!target.exists());
        Ok(())
    }

    #[test]
    fn private_repository_starts_clean_with_independent_metadata() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("repo");
        repository(&root)?;
        read_git(
            &root,
            &[
                "remote",
                "add",
                "host-only",
                "https://example.invalid/source",
            ],
        )?;
        let source = Project::new(root.clone(), None)?;
        let developer = temp.path().join("developer");
        let reviewer = temp.path().join("reviewer");
        for path in [&developer, &reviewer] {
            source.seed(path)?;
            let metadata = path.with_extension("metadata");
            init_repository(path, &metadata)?;
            assert!(!path.join(".git").exists());
            assert!(metadata.join("HEAD").is_file());
            fs::rename(&metadata, path.join(".git"))?;
            assert_eq!(read_git(path, &["branch", "--show-current"])?, b"main\n");
            assert!(read_git(path, &["status", "--porcelain"])?.is_empty());
            assert!(read_git(path, &["remote"])?.is_empty());
        }
        read_git(&developer, &["switch", "-qc", "developer-local"])?;
        fs::write(developer.join("note.txt"), "private change\n")?;
        read_git(&developer, &["commit", "-qam", "developer change"])?;
        assert_eq!(
            read_git(&developer, &["log", "-1", "--format=%s"])?,
            b"developer change\n"
        );
        assert!(read_git(&reviewer, &["branch", "--list", "developer-local"])?.is_empty());
        assert_eq!(
            fs::read_to_string(reviewer.join("note.txt"))?,
            "committed\n"
        );
        assert_eq!(
            read_git(&root, &["log", "-1", "--format=%s"])?,
            b"baseline\n"
        );
        assert_eq!(read_git(&root, &["remote"])?, b"host-only\n");
        Ok(())
    }

    #[test]
    fn refuses_workspace_symlinks_and_escaping_allowlist_paths() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("repo");
        repository(&root)?;
        let other = temp.path().join("outside.txt");
        fs::write(&other, "outside\n")?;
        fs::remove_file(root.join("note.txt"))?;
        std::os::unix::fs::symlink(&other, root.join("note.txt"))?;
        let worktree = Project::new(
            root.clone(),
            Some(GitOptions {
                mode: GitMode::Worktree,
                include_untracked: vec![],
            }),
        )?;
        assert!(worktree.seed(&temp.path().join("tree")).is_err());
        assert!(
            Project::new(
                root,
                Some(GitOptions {
                    mode: GitMode::Worktree,
                    include_untracked: vec!["../outside.txt".into()],
                })
            )
            .is_err()
        );
        Ok(())
    }
}
