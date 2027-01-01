//! Splits a unified diff into one segment per file.
//!
//! `diffy` parses the patch of a single file and refuses what `git diff` prints around it, so the
//! structure is read here: file headers, and the line counts of each hunk. The counts decide
//! where a hunk ends. Without them, a removed line that starts with `-- ` reads as a file header.
//! Only the hunks go on to `diffy`. Anything unclear is an error, never skipped, because skipped
//! lines would be a change that the caller asked for and did not get.

/// The part of a patch for one file.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PatchSegment {
    /// Path in the `---` header, without `a/` or `b/`.
    pub(crate) original: Option<String>,
    /// Path in the `+++` header, without `a/` or `b/`.
    pub(crate) modified: Option<String>,
    /// Hunk headers and lines, each ending in a line break.
    pub(crate) hunks: String,
}

impl PatchSegment {
    /// The file this segment changes: the new path, or the old one when the file is deleted.
    pub(crate) fn target(&self) -> Option<&str> {
        [&self.modified, &self.original]
            .into_iter()
            .flatten()
            .map(String::as_str)
            .find(|p| *p != "/dev/null")
    }
}

/// Header lines of a `diff --git` section for changes this tool cannot make.
const UNSUPPORTED_GIT_HEADERS: &[&str] = &[
    "old mode ",
    "new mode ",
    "rename from ",
    "rename to ",
    "copy from ",
    "copy to ",
    "Binary files ",
    "GIT binary patch",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Position {
    /// Before the first file header of a section: commit messages, `index` lines and so on.
    Preamble,
    /// After a `---` header.
    Header,
    /// Inside a hunk, with this many old and new lines still to come.
    Hunk { old: usize, new: usize },
    /// After a complete hunk.
    BetweenHunks,
}

/// Parses a patch for one or more files, as `diff -u` and `git diff` print it.
pub(crate) fn parse_unified_patch(text: &str) -> Result<Vec<PatchSegment>, String> {
    let segments = parse(text, None)?;
    if segments.is_empty() {
        return Err("patch must contain at least one unified diff file header (--- )".into());
    }
    Ok(segments)
}

/// Parses `@@` hunks without file headers, for the file `path`.
pub(crate) fn parse_hunks(path: &str, text: &str) -> Result<PatchSegment, String> {
    let segment = PatchSegment {
        original: Some(path.to_owned()),
        modified: Some(path.to_owned()),
        hunks: String::new(),
    };
    let mut segments = parse(text, Some(segment))?;
    match (segments.pop(), segments.is_empty()) {
        (Some(segment), true) => Ok(segment),
        _ => Err("patch must contain hunks for one file only".into()),
    }
}

fn parse(text: &str, first: Option<PatchSegment>) -> Result<Vec<PatchSegment>, String> {
    let text = text.strip_suffix('\n').unwrap_or(text);
    let mut lines = text.split('\n').enumerate().peekable();
    // A patch sent with CRLF line ends has them on its headers too. Otherwise a carriage return
    // belongs to the file.
    let is_crlf = text
        .split('\n')
        .find(|l| l.starts_with("--- ") || l.starts_with("@@ "))
        .is_some_and(|l| l.ends_with('\r'));

    let mut segments = Vec::new();
    let mut position = if first.is_some() {
        Position::Header
    } else {
        Position::Preamble
    };
    let mut current = first;
    // `diff --git` line of the section being read, until its file header is seen.
    let mut git_section: Option<&str> = None;

    while let Some((index, raw)) = lines.next() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let number = index + 1;

        if let Position::Hunk { old, new } = position {
            let Some(segment) = current.as_mut() else {
                return Err(format!("patch line {number}: hunk without a file header"));
            };
            let body = if is_crlf { line } else { raw };
            let (old, new) = match body.as_bytes().first() {
                None | Some(b' ' | b'\r') => (old.checked_sub(1), new.checked_sub(1)),
                Some(b'-') => (old.checked_sub(1), Some(new)),
                Some(b'+') => (Some(old), new.checked_sub(1)),
                Some(b'\\') => {
                    push_no_newline_marker(&mut segment.hunks);
                    continue;
                }
                Some(_) => (None, None),
            };
            let (Some(old), Some(new)) = (old, new) else {
                return Err(format!(
                    "patch line {number}: the hunk does not match the line counts in its @@ header"
                ));
            };
            push_line(&mut segment.hunks, body);
            position = if old == 0 && new == 0 {
                Position::BetweenHunks
            } else {
                Position::Hunk { old, new }
            };
            continue;
        }

        if let Some(name) = line.strip_prefix("--- ") {
            finish(&mut segments, current.take())?;
            git_section = None;
            let original = Some(header_path(name, number)?);
            let modified = match lines.peek() {
                Some((_, next)) if next.starts_with("+++ ") => {
                    let name = next.strip_suffix('\r').unwrap_or(next);
                    let path = header_path(&name[4..], number + 1)?;
                    lines.next();
                    Some(path)
                }
                _ => None,
            };
            current = Some(PatchSegment {
                original,
                modified,
                hunks: String::new(),
            });
            position = Position::Header;
        } else if line.starts_with("@@ ") {
            let Some(segment) = current.as_mut() else {
                return Err(format!("patch line {number}: hunk without a file header"));
            };
            let (old, new) = hunk_counts(line)
                .ok_or_else(|| format!("patch line {number}: malformed @@ hunk header"))?;
            push_line(&mut segment.hunks, line);
            position = if old == 0 && new == 0 {
                Position::BetweenHunks
            } else {
                Position::Hunk { old, new }
            };
        } else if line.starts_with("diff ") {
            finish(&mut segments, current.take())?;
            refuse_unchanged_section(git_section)?;
            git_section = line.starts_with("diff --git ").then_some(line);
            position = Position::Preamble;
        } else if position == Position::Preamble {
            if git_section.is_some() && UNSUPPORTED_GIT_HEADERS.iter().any(|h| line.starts_with(h))
            {
                return Err(format!(
                    "patch line {number}: `{line}` is not supported; only the content of existing text files can be patched"
                ));
            }
        } else if position == Position::BetweenHunks && line.starts_with('\\') {
            if let Some(segment) = current.as_mut() {
                push_no_newline_marker(&mut segment.hunks);
            }
        } else if position == Position::BetweenHunks
            && (line.starts_with("Index: ") || is_mail_signature(line, lines.peek()))
        {
            finish(&mut segments, current.take())?;
            position = Position::Preamble;
        } else if !line.is_empty() {
            return Err(format!(
                "patch line {number} belongs to no hunk; check the line counts in the @@ headers"
            ));
        }
    }

    if matches!(position, Position::Hunk { .. }) {
        return Err("the patch ends inside a hunk; check the line counts in the @@ headers".into());
    }
    finish(&mut segments, current)?;
    refuse_unchanged_section(git_section)?;
    Ok(segments)
}

/// `-- ` and a version, which `git format-patch` puts at the end. Without the version, the line is
/// a removed `- ` that the hunk header did not count.
fn is_mail_signature(line: &str, next: Option<&(usize, &str)>) -> bool {
    line == "-- " && next.is_some_and(|(_, l)| l.starts_with(|c: char| c.is_ascii_digit()))
}

fn finish(segments: &mut Vec<PatchSegment>, segment: Option<PatchSegment>) -> Result<(), String> {
    let Some(segment) = segment else {
        return Ok(());
    };
    if segment.hunks.is_empty() {
        return Err(format!(
            "the patch for {} has no @@ hunks",
            segment.target().unwrap_or("a file")
        ));
    }
    segments.push(segment);
    Ok(())
}

fn refuse_unchanged_section(git_section: Option<&str>) -> Result<(), String> {
    match git_section {
        Some(line) => Err(format!(
            "`{line}` has no ---/+++ headers; only the content of existing text files can be patched"
        )),
        None => Ok(()),
    }
}

fn push_line(hunks: &mut String, line: &str) {
    hunks.push_str(line);
    hunks.push('\n');
}

/// Git translates this marker; `diffy` knows only the English one.
fn push_no_newline_marker(hunks: &mut String) {
    push_line(hunks, "\\ No newline at end of file");
}

/// Old and new line counts of `@@ -a,b +c,d @@`.
fn hunk_counts(line: &str) -> Option<(usize, usize)> {
    let (ranges, _) = line.strip_prefix("@@ ")?.split_once(" @@")?;
    let (old, new) = ranges.split_once(' ')?;
    let count = |range: &str| match range.split_once(',') {
        Some((_, n)) => n.parse().ok(),
        None => Some(1),
    };
    Some((
        count(old.strip_prefix('-')?)?,
        count(new.strip_prefix('+')?)?,
    ))
}

/// Path in a `---` or `+++` header, without timestamp, quotes and `a/` or `b/`.
fn header_path(header: &str, number: usize) -> Result<String, String> {
    let name = header.split('\t').next().unwrap_or(header).trim();
    let name = match name.strip_prefix('"') {
        Some(quoted) => unquote(quoted)
            .ok_or_else(|| format!("patch line {number}: malformed quoted file name"))?,
        None => name.to_owned(),
    };
    let name = name
        .strip_prefix("a/")
        .or_else(|| name.strip_prefix("b/"))
        .unwrap_or(&name);
    if name.is_empty() {
        return Err(format!("patch line {number}: missing file name"));
    }
    if name.contains(char::is_control) {
        return Err(format!(
            "patch line {number}: control characters in file names are not supported"
        ));
    }
    Ok(name.replace('\\', "/"))
}

/// Decodes the rest of a name that git quoted C-style, such as `caf\303\251.txt"`.
fn unquote(quoted: &str) -> Option<String> {
    let bytes = quoted.strip_suffix('"')?.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut rest = bytes.iter().copied();
    while let Some(b) = rest.next() {
        if b != b'\\' {
            out.push(b);
            continue;
        }
        out.push(match rest.next()? {
            b'a' => 0x07,
            b'b' => 0x08,
            b't' => b'\t',
            b'n' => b'\n',
            b'v' => 0x0b,
            b'f' => 0x0c,
            b'r' => b'\r',
            b @ (b'"' | b'\\') => b,
            high @ b'0'..=b'3' => {
                let mut value = high - b'0';
                for _ in 0..2 {
                    let digit = rest.next().filter(|d| (b'0'..=b'7').contains(d))?;
                    value = value * 8 + (digit - b'0');
                }
                value
            }
            _ => return None,
        });
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn targets(text: &str) -> Vec<String> {
        parse_unified_patch(text)
            .unwrap()
            .iter()
            .map(|s| s.target().unwrap().to_owned())
            .collect()
    }

    #[test]
    fn names_in_plain_git_output_are_decoded() {
        let text = "diff --git \"a/caf\\303\\251.txt\" \"b/caf\\303\\251.txt\"\nindex 1..2 100644\n\
                    --- \"a/caf\\303\\251.txt\"\n+++ \"b/caf\\303\\251.txt\"\n@@ -1 +1 @@\n-a\n+b\n\
                    diff --git a/my file.txt b/my file.txt\nindex 1..2 100644\n\
                    --- a/my file.txt\t\n+++ b/my file.txt\t\n@@ -1 +1 @@ fn x()\n-a\n+b\n";
        assert_eq!(targets(text), ["café.txt", "my file.txt"]);
    }

    #[test]
    fn control_characters_in_names_are_refused() {
        for name in [
            r#""a/x\nfiles left changed: y""#,
            r#""a/x\033[2K""#,
            "a/x\u{9b}y",
        ] {
            let text = format!("--- {name}\n+++ {name}\n@@ -1 +1 @@\n-a\n+b\n");
            let error = parse_unified_patch(&text).unwrap_err();
            assert!(error.contains("control characters"), "{error}");
        }
    }

    /// A removed SQL comment `-- x` is written `--- x`, and an added `++ y` is written `+++ y`.
    #[test]
    fn hunk_lines_that_look_like_headers_stay_in_their_hunk() {
        let text =
            "--- a/q.sql\n+++ b/q.sql\n@@ -1,2 +1,2 @@\n--- .git/config\n+++ .git/config\n x\n";
        assert_eq!(targets(text), ["q.sql"]);
    }

    #[test]
    fn mail_patches_with_message_and_signature_parse() {
        let text = "From 1 Mon\nSubject: [PATCH] x\n\n---\n a.txt | 2 +-\n\ndiff --git a/a.txt b/a.txt\nindex 1..2 100644\n\
                    --- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-a\n+b\n-- \n2.39.0\n\n";
        assert_eq!(targets(text), ["a.txt"]);
    }

    #[test]
    fn nothing_is_skipped_silently() {
        for (text, why) in [
            ("no patch", "at least one"),
            ("--- a/f\n+++ b/f\n", "no @@ hunks"),
            (
                "--- a/f\n+++ b/f\n@@ -1 +1 @@\n-a\n+b\n+c\n",
                "belongs to no hunk",
            ),
            (
                "--- a/f\n+++ b/f\n@@ -1 +1 @@\n-a\n+b\n-- \n",
                "belongs to no hunk",
            ),
            ("--- a/f\n+++ b/f\n@@ -1,2 +1,2 @@\n-a\n+b\n", "ends inside"),
            (
                "--- a/f\n+++ b/f\n@@ -1,2 +1 @@\n-a\n+b\n+c\n",
                "does not match",
            ),
            ("--- a/f\n+++ b/f\n@@ x @@\n-a\n+b\n", "malformed @@"),
            (
                "diff --git a/f b/g\nsimilarity index 100%\nrename from f\nrename to g\n",
                "rename from",
            ),
            (
                "diff --git a/f b/f\nold mode 100644\nnew mode 100755\nindex 1..2\n--- a/f\n+++ b/f\n@@ -1 +1 @@\n-a\n+b\n",
                "old mode",
            ),
            (
                "diff --git a/f b/f\nnew file mode 100644\nindex 0..1\n",
                "no ---/+++",
            ),
            (
                "diff --git a/f b/f\nBinary files a/f and b/f differ\n",
                "Binary",
            ),
        ] {
            let error = parse_unified_patch(text).unwrap_err();
            assert!(error.contains(why), "{text:?}: {error}");
        }
    }

    #[test]
    fn carriage_returns_are_file_content_unless_the_headers_have_them_too() {
        let body = |text: &str| parse_unified_patch(text).unwrap()[0].hunks.clone();
        assert_eq!(
            body("--- a/f\n+++ b/f\n@@ -1 +1 @@\n-a\r\n+b\r\n"),
            "@@ -1 +1 @@\n-a\r\n+b\r\n"
        );
        assert_eq!(
            body("--- a/f\r\n+++ b/f\r\n@@ -1 +1 @@\r\n-a\r\n+b\r\n"),
            "@@ -1 +1 @@\n-a\n+b\n"
        );
    }
}
