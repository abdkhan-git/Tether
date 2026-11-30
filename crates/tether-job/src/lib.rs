//! Tether's own Compute jobs: pack a folder into an archive, convert or
//! resize images. Design: docs/compute-design.md.
//!
//! This runs **inside the job sandbox**, as the program `tether-job`, in a job
//! folder the daemon prepared:
//!
//! ```text
//! job/input            the shelf item: one file, or a folder of files
//! job/output.<ext>     what an archive job, or an image job on one file, writes
//! job/output/          what an image job on a folder writes
//! ```
//!
//! Its arguments are exactly [`tether_core::compute::Preset::job_args`] of one
//! preset; anything else is refused. It prints `progress <per mille>` lines,
//! and exits 0 when done, [`EXIT_BAD_INPUT`] when the input is not what the
//! job accepts, [`EXIT_FAILED`] on any other failure, [`EXIT_USAGE`] on bad
//! arguments. It trusts nothing about the input: types are judged from the
//! first bytes, image sizes are bounded before decoding, links are not
//! followed, and it writes only fixed names in its own folder.

#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use tether_core::compute::{Edge, ImageFormat, Preset};

pub const EXIT_BAD_INPUT: i32 = 2;
pub const EXIT_FAILED: i32 = 3;
pub const EXIT_USAGE: i32 = 64;

/// Most images in one job (docs/compute-design.md, "Limits").
pub const MAX_IMAGES: usize = 1_000;
/// Most pixels in one image: 100 megapixels.
pub const MAX_PIXELS: u64 = 100_000_000;
/// Most memory the image decoder may allocate for one image.
pub const MAX_DECODE_ALLOC: u64 = 1 << 30;
/// Most files an archive job takes (as a shelf folder may hold).
pub const MAX_FILES: usize = tether_core::shelf::MAX_ENTRIES;
/// JPEG quality for converted images.
pub const JPEG_QUALITY: u8 = 85;

#[derive(Debug)]
pub enum JobError {
    /// The input is not something this job accepts.
    BadInput(String),
    Io(io::Error),
}

impl From<io::Error> for JobError {
    fn from(e: io::Error) -> Self {
        JobError::Io(e)
    }
}

impl std::fmt::Display for JobError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JobError::BadInput(why) => write!(f, "bad input: {why}"),
            JobError::Io(e) => write!(f, "{e}"),
        }
    }
}

/// What a finished job made, for its last output line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Done {
    /// The file or folder written, relative to the job folder.
    pub output: PathBuf,
    /// Files put in the archive, or images converted.
    pub items: usize,
    /// Files left out (not images, for an image job).
    pub skipped: usize,
}

/// Progress in per mille, reported at most once per change.
pub struct Progress<'a> {
    total: u64,
    done: u64,
    last: Option<u16>,
    report: &'a mut dyn FnMut(u16),
}

impl<'a> Progress<'a> {
    pub fn new(total: u64, report: &'a mut dyn FnMut(u16)) -> Self {
        Self { total: total.max(1), done: 0, last: None, report }
    }

    fn add(&mut self, n: u64) {
        self.done = self.done.saturating_add(n).min(self.total);
        let permille = u16::try_from(u128::from(self.done) * 1000 / u128::from(self.total)).unwrap_or(1000);
        if self.last != Some(permille) {
            self.last = Some(permille);
            (self.report)(permille);
        }
    }
}

/// Run `preset` in the job folder `dir`.
pub fn run(preset: Preset, dir: &Path, report: &mut dyn FnMut(u16)) -> Result<Done, JobError> {
    let input = dir.join("input");
    let meta = input.symlink_metadata().map_err(|_| JobError::BadInput("no input".into()))?;
    if meta.file_type().is_symlink() {
        return Err(JobError::BadInput("the input is a link".into()));
    }
    match preset {
        Preset::ArchiveZip => archive_zip(&input, &dir.join("output.zip"), report),
        Preset::ArchiveTarZst => archive_tar_zst(&input, &dir.join("output.tar.zst"), report),
        Preset::Image { format, edge } => images(&input, dir, format, edge, report),
        other => Err(JobError::BadInput(format!("{other:?} is not one of Tether's own jobs"))),
    }
}

/// The files of the input with their archive names (`/`-separated), sorted,
/// so the same input always gives the same archive. A single file is named
/// `input`; the daemon renames the output, not the entries.
fn files(input: &Path) -> Result<Vec<(PathBuf, String, u64)>, JobError> {
    let meta = input.symlink_metadata()?;
    if meta.is_file() {
        return Ok(vec![(input.to_path_buf(), "input".into(), meta.len())]);
    }
    let mut out = Vec::new();
    let mut stack = vec![(input.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = stack.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let name =
                entry.file_name().into_string().map_err(|_| JobError::BadInput("a name is not Unicode".into()))?;
            let rel = if prefix.is_empty() { name } else { format!("{prefix}/{name}") };
            let meta = entry.path().symlink_metadata()?;
            if meta.file_type().is_symlink() {
                continue; // never followed
            } else if meta.is_dir() {
                stack.push((entry.path(), rel));
            } else {
                out.push((entry.path(), rel, meta.len()));
            }
            if out.len() > MAX_FILES {
                return Err(JobError::BadInput(format!("more than {MAX_FILES} files")));
            }
        }
    }
    out.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(out)
}

/// Copy `from` to `to` in 1 MiB pieces, reporting each.
fn copy_counting(from: &Path, to: &mut dyn Write, progress: &mut Progress) -> io::Result<()> {
    let mut file = File::open(from)?;
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        to.write_all(&buf[..n])?;
        progress.add(n as u64);
    }
}

fn archive_zip(input: &Path, out: &Path, report: &mut dyn FnMut(u16)) -> Result<Done, JobError> {
    use zip::write::SimpleFileOptions;
    let files = files(input)?;
    let mut progress = Progress::new(files.iter().map(|f| f.2).sum(), report);
    let mut zip = zip::ZipWriter::new(BufWriter::new(File::create_new(out)?));
    let options = SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .large_file(true)
        .last_modified_time(zip::DateTime::default());
    for (path, name, _) in &files {
        zip.start_file(name.as_str(), options).map_err(|e| JobError::Io(io::Error::other(e)))?;
        copy_counting(path, &mut zip, &mut progress)?;
    }
    zip.finish().map_err(|e| JobError::Io(io::Error::other(e)))?.flush()?;
    Ok(Done { output: "output.zip".into(), items: files.len(), skipped: 0 })
}

fn archive_tar_zst(input: &Path, out: &Path, report: &mut dyn FnMut(u16)) -> Result<Done, JobError> {
    let files = files(input)?;
    let mut progress = Progress::new(files.iter().map(|f| f.2).sum(), report);
    let encoder = zstd::Encoder::new(BufWriter::new(File::create_new(out)?), 3)?;
    let mut tar = tar::Builder::new(encoder);
    tar.follow_symlinks(false);
    for (path, name, size) in &files {
        let mut header = tar::Header::new_gnu();
        header.set_size(*size);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_entry_type(tar::EntryType::Regular);
        let mut reader = ProgressReader { inner: File::open(path)?, progress: &mut progress };
        tar.append_data(&mut header, name, &mut reader)?;
    }
    let encoder = tar.into_inner()?;
    encoder.finish()?.flush()?;
    Ok(Done { output: "output.tar.zst".into(), items: files.len(), skipped: 0 })
}

struct ProgressReader<'p, 'r> {
    inner: File,
    progress: &'p mut Progress<'r>,
}

impl Read for ProgressReader<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.progress.add(n as u64);
        Ok(n)
    }
}

/// What an image file is, from its first bytes. `None` for anything else.
pub fn sniff_image(head: &[u8]) -> Option<image::ImageFormat> {
    use image::ImageFormat as F;
    if head.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(F::Png)
    } else if head.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some(F::Jpeg)
    } else if head.len() >= 12 && &head[..4] == b"RIFF" && &head[8..12] == b"WEBP" {
        Some(F::WebP)
    } else if head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a") {
        Some(F::Gif)
    } else if head.starts_with(b"BM") {
        Some(F::Bmp)
    } else {
        None
    }
}

fn extension(format: ImageFormat) -> &'static str {
    match format {
        ImageFormat::Jpeg => "jpg",
        ImageFormat::Png => "png",
        ImageFormat::WebP => "webp",
    }
}

fn images(
    input: &Path,
    dir: &Path,
    format: ImageFormat,
    edge: Edge,
    report: &mut dyn FnMut(u16),
) -> Result<Done, JobError> {
    let single = input.symlink_metadata()?.is_file();
    let mut candidates: Vec<(PathBuf, String)> = Vec::new();
    let mut skipped = 0usize;
    for (path, name, _) in files(input)? {
        let mut head = [0u8; 16];
        let n = File::open(&path)?.read(&mut head)?;
        if sniff_image(&head[..n]).is_some() {
            candidates.push((path, name));
        } else {
            skipped += 1;
        }
    }
    if candidates.is_empty() {
        return Err(JobError::BadInput("no images".into()));
    }
    if candidates.len() > MAX_IMAGES {
        return Err(JobError::BadInput(format!("more than {MAX_IMAGES} images")));
    }
    let mut progress = Progress::new(candidates.len() as u64, report);
    let ext = extension(format);
    if single {
        let output = PathBuf::from(format!("output.{ext}"));
        convert(&candidates[0].0, &dir.join(&output), format, edge)?;
        progress.add(1);
        return Ok(Done { output, items: 1, skipped });
    }
    let out_dir = dir.join("output");
    std::fs::create_dir(&out_dir)?;
    for (path, name) in &candidates {
        let target = out_dir.join(Path::new(name).with_extension(ext));
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        convert(path, &free_name(&target), format, edge)?;
        progress.add(1);
    }
    Ok(Done { output: "output".into(), items: candidates.len(), skipped })
}

/// `path`, or `name (2).ext` and so on if it is taken (two inputs such as
/// `a.png` and `a.jpg` both become `a.jpg`).
fn free_name(path: &Path) -> PathBuf {
    if !path.exists() {
        return path.to_path_buf();
    }
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("image");
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
    (2..)
        .map(|i| path.with_file_name(format!("{stem} ({i}).{ext}")))
        .find(|p| !p.exists())
        .expect("some number is free")
}

/// Decode one image within limits, scale it down if asked, encode it.
fn convert(from: &Path, to: &Path, format: ImageFormat, edge: Edge) -> Result<(), JobError> {
    let bad = |e: image::ImageError| JobError::BadInput(format!("{}: {e}", from.display()));
    let mut head = [0u8; 16];
    let n = File::open(from)?.read(&mut head)?;
    let kind = sniff_image(&head[..n]).ok_or_else(|| JobError::BadInput("not an image".into()))?;
    let open = || -> Result<image::ImageReader<io::BufReader<File>>, JobError> {
        let mut reader = image::ImageReader::new(io::BufReader::new(File::open(from)?));
        reader.set_format(kind); // never guessed from the name
        let mut limits = image::Limits::default();
        limits.max_alloc = Some(MAX_DECODE_ALLOC);
        limits.max_image_width = Some(50_000);
        limits.max_image_height = Some(50_000);
        reader.limits(limits);
        Ok(reader)
    };
    let (w, h) = open()?.into_dimensions().map_err(bad)?;
    if u64::from(w) * u64::from(h) > MAX_PIXELS {
        return Err(JobError::BadInput(format!("{w}x{h} is over {MAX_PIXELS} pixels")));
    }
    let mut img = open()?.decode().map_err(bad)?;
    let max = match edge {
        Edge::Px1920 => Some(1920),
        Edge::Px3840 => Some(3840),
        Edge::Unchanged => None,
    };
    if let Some(max) = max.filter(|m| w.max(h) > *m) {
        img = img.resize(max, max, image::imageops::FilterType::Lanczos3);
    }
    let mut out = BufWriter::new(File::create_new(to)?);
    let failed = |e: image::ImageError| JobError::Io(io::Error::other(e));
    match format {
        ImageFormat::Jpeg => {
            let rgb = image::DynamicImage::ImageRgb8(img.to_rgb8());
            let encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, JPEG_QUALITY);
            rgb.write_with_encoder(encoder).map_err(failed)?;
        }
        ImageFormat::Png => img.write_to(&mut out, image::ImageFormat::Png).map_err(failed)?,
        ImageFormat::WebP => {
            // The encoder takes 8-bit RGB or RGBA (lossless WebP).
            let rgba = image::DynamicImage::ImageRgba8(img.to_rgba8());
            rgba.write_to(&mut out, image::ImageFormat::WebP).map_err(failed)?;
        }
    }
    out.flush()?;
    Ok(())
}

/// The whole program: `args` are the arguments after the program name (and
/// after `job`, when `tetherd job ...` runs it). Prints progress and the
/// result to standard output, problems to standard error, and returns the
/// exit code. The working folder is the job folder.
pub fn main_with_args(args: &[String]) -> i32 {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let Some(preset) = Preset::from_job_args(&args) else {
        eprintln!("tether-job: not a job: {args:?}");
        return EXIT_USAGE;
    };
    let dir = match std::env::current_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("tether-job: no working folder: {e}");
            return EXIT_FAILED;
        }
    };
    let stdout = io::stdout();
    let mut report = |permille: u16| {
        let mut out = stdout.lock();
        let _ = writeln!(out, "progress {permille}");
        let _ = out.flush();
    };
    match run(preset, &dir, &mut report) {
        Ok(done) => {
            println!("done {} {} {}", done.items, done.skipped, done.output.display());
            0
        }
        Err(e) => {
            eprintln!("tether-job: {e}");
            match e {
                JobError::BadInput(_) => EXIT_BAD_INPUT,
                JobError::Io(_) => EXIT_FAILED,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    static NEXT: AtomicU32 = AtomicU32::new(0);

    /// A fresh job folder, removed when dropped.
    struct Job(PathBuf);

    impl Job {
        fn new() -> Self {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("tether-job-test-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Job(dir)
        }

        fn input_file(&self, bytes: &[u8]) {
            std::fs::write(self.0.join("input"), bytes).unwrap();
        }

        fn input_folder(&self, files: &[(&str, &[u8])]) {
            for (name, bytes) in files {
                let path = self.0.join("input").join(name);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, bytes).unwrap();
            }
        }

        fn run(&self, preset: Preset) -> (Result<Done, JobError>, Vec<u16>) {
            let mut seen = Vec::new();
            let result = run(preset, &self.0, &mut |p| seen.push(p));
            (result, seen)
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn png(w: u32, h: u32) -> Vec<u8> {
        let img = image::RgbaImage::from_fn(w, h, |x, y| image::Rgba([(x % 256) as u8, (y % 256) as u8, 128, 255]));
        let mut out = io::Cursor::new(Vec::new());
        img.write_to(&mut out, image::ImageFormat::Png).unwrap();
        out.into_inner()
    }

    const FOLDER: &[(&str, &[u8])] = &[("b.txt", b"second"), ("a.txt", b"first"), ("sub/c.bin", &[0u8; 300_000])];

    #[test]
    fn a_folder_packs_into_a_zip_that_reads_back_the_same() {
        let job = Job::new();
        job.input_folder(FOLDER);
        let (done, progress) = job.run(Preset::ArchiveZip);
        let done = done.unwrap();
        assert_eq!((done.output.as_path(), done.items), (Path::new("output.zip"), 3));
        assert_eq!(progress.last(), Some(&1000));
        assert!(progress.windows(2).all(|w| w[0] < w[1]), "progress only goes up: {progress:?}");
        let mut zip = zip::ZipArchive::new(File::open(job.0.join("output.zip")).unwrap()).unwrap();
        let names: Vec<String> = zip.file_names().map(|n| n.unwrap().into_owned()).collect();
        assert_eq!(names, ["a.txt", "b.txt", "sub/c.bin"]);
        for (name, bytes) in FOLDER {
            let mut got = Vec::new();
            zip.by_name(name).unwrap().read_to_end(&mut got).unwrap();
            assert_eq!(&got, bytes);
        }
    }

    #[test]
    fn a_folder_packs_into_a_tar_zst_that_reads_back_the_same_and_the_same_input_gives_the_same_bytes() {
        let read_back = |path: &Path| {
            let mut tar = tar::Archive::new(zstd::Decoder::new(File::open(path).unwrap()).unwrap());
            let mut got = Vec::new();
            for entry in tar.entries().unwrap() {
                let mut entry = entry.unwrap();
                let name = entry.path().unwrap().to_string_lossy().replace('\\', "/");
                let mut bytes = Vec::new();
                entry.read_to_end(&mut bytes).unwrap();
                got.push((name, bytes));
            }
            got
        };
        let (one, two) = (Job::new(), Job::new());
        for job in [&one, &two] {
            job.input_folder(FOLDER);
            assert_eq!(job.run(Preset::ArchiveTarZst).0.unwrap().items, 3);
        }
        let got = read_back(&one.0.join("output.tar.zst"));
        let mut want: Vec<(String, Vec<u8>)> = FOLDER.iter().map(|(n, b)| (n.to_string(), b.to_vec())).collect();
        want.sort();
        assert_eq!(got, want);
        let bytes = |job: &Job, name: &str| std::fs::read(job.0.join(name)).unwrap();
        assert_eq!(bytes(&one, "output.tar.zst"), bytes(&two, "output.tar.zst"));
        for job in [&one, &two] {
            job.run(Preset::ArchiveZip).0.unwrap();
        }
        assert_eq!(bytes(&one, "output.zip"), bytes(&two, "output.zip"));
    }

    #[test]
    fn one_file_is_archived_under_a_fixed_name_and_never_over_an_existing_output() {
        let job = Job::new();
        job.input_file(b"just one");
        assert_eq!(job.run(Preset::ArchiveZip).0.unwrap().items, 1);
        // A second run must not replace what is there.
        assert!(matches!(job.run(Preset::ArchiveZip).0, Err(JobError::Io(_))));
    }

    #[test]
    fn an_image_is_scaled_down_to_its_long_edge_and_never_up() {
        let job = Job::new();
        job.input_file(&png(4000, 2000));
        let done = job.run(Preset::Image { format: ImageFormat::Jpeg, edge: Edge::Px1920 }).0.unwrap();
        assert_eq!(done.output, Path::new("output.jpg"));
        let out = image::open(job.0.join("output.jpg")).unwrap();
        assert_eq!((out.width(), out.height()), (1920, 960));
        assert_eq!(sniff_image(&std::fs::read(job.0.join("output.jpg")).unwrap()), Some(image::ImageFormat::Jpeg));

        let small = Job::new();
        small.input_file(&png(300, 200));
        small.run(Preset::Image { format: ImageFormat::WebP, edge: Edge::Px3840 }).0.unwrap();
        let out = image::open(small.0.join("output.webp")).unwrap();
        assert_eq!((out.width(), out.height()), (300, 200));
    }

    #[test]
    fn a_folder_of_images_skips_what_is_not_one_and_keeps_clashing_names_apart() {
        let job = Job::new();
        let (a, b) = (png(64, 64), png(32, 32));
        let mut jpeg = io::Cursor::new(Vec::new());
        image::DynamicImage::ImageRgb8(image::RgbImage::new(16, 16))
            .write_to(&mut jpeg, image::ImageFormat::Jpeg)
            .unwrap();
        let jpeg = jpeg.into_inner();
        job.input_folder(&[
            ("a.png", &a),
            ("a.jpg", &jpeg),
            ("deep/b.png", &b),
            ("notes.txt", b"not an image"),
            ("fake.png", b"<svg>also not one</svg>"),
        ]);
        let done = job.run(Preset::Image { format: ImageFormat::Png, edge: Edge::Unchanged }).0.unwrap();
        assert_eq!((done.output.as_path(), done.items, done.skipped), (Path::new("output"), 3, 2));
        let out = job.0.join("output");
        assert!(out.join("a.png").exists() && out.join("a (2).png").exists() && out.join("deep/b.png").exists());
    }

    #[test]
    fn hostile_images_are_refused_without_decoding_them() {
        // A PNG header that claims 60,000 x 60,000 pixels (3.6 gigapixels).
        let mut huge = png(1, 1);
        huge[16..20].copy_from_slice(&60_000u32.to_be_bytes());
        huge[20..24].copy_from_slice(&60_000u32.to_be_bytes());
        // A PNG cut short.
        let truncated = png(64, 64)[..100].to_vec();
        for (what, bytes) in [("huge", huge), ("truncated", truncated), ("text", b"hello".to_vec())] {
            let job = Job::new();
            job.input_file(&bytes);
            let result = job.run(Preset::Image { format: ImageFormat::Jpeg, edge: Edge::Unchanged }).0;
            assert!(matches!(result, Err(JobError::BadInput(_))), "{what}: {result:?}");
            assert!(!job.0.join("output.jpg").exists(), "{what}");
        }
    }

    #[test]
    fn external_tools_presets_and_missing_input_are_refused() {
        let job = Job::new();
        assert!(matches!(job.run(Preset::ArchiveZip).0, Err(JobError::BadInput(_))));
        job.input_file(b"x");
        assert!(matches!(job.run(Preset::VideoH265).0, Err(JobError::BadInput(_))));
    }
}
