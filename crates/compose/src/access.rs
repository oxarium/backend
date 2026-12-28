//! The tree with its values filled in: every value by its type, every refusal with its place.

use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;

use crate::env::{Files, Look};
use crate::finding::{Code, Finding, Place, shown};
use crate::interpolate::{self, Broken, How, NAME_MAX, Use, Values};
use crate::repository::{Repository, RepositoryFile, Unfit};
use crate::units;
use crate::yaml::{Entry, Id, Tree, Value, float_text};

/// What the values may come to once they are filled in, counted each time that one is used: one long
/// text can stand behind thousands of aliases.
const BYTES_MAX: usize = 4 * 1024 * 1024;

/// Where a key stands, for people: `volumes[1].source`.
#[derive(Clone, Copy)]
pub(crate) struct Path<'a> {
    up: Option<&'a Path<'a>>,
    step: Step<'a>,
}

#[derive(Clone, Copy)]
enum Step<'a> {
    Top,
    Key(&'a str),
    Item(usize),
}

impl Path<'_> {
    pub const TOP: Path<'static> = Path { up: None, step: Step::Top };

    pub fn key<'b>(&'b self, key: &'b str) -> Path<'b> {
        Path { up: Some(self), step: Step::Key(key) }
    }

    pub fn item(&self, item: usize) -> Path<'_> {
        Path { up: Some(self), step: Step::Item(item) }
    }
}

impl fmt::Display for Path<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(up) = self.up {
            up.fmt(f)?;
        }
        match self.step {
            Step::Top => Ok(()),
            Step::Key(key) => {
                if self.up.is_some_and(|up| !matches!(up.step, Step::Top)) {
                    f.write_str(".")?;
                }
                f.write_str(&shown(key))
            }
            Step::Item(item) => write!(f, "[{item}]"),
        }
    }
}

/// Whether a file is only there so that Git keeps the folder.
fn keeps_a_folder(path: &str) -> bool {
    matches!(path.rsplit('/').next(), Some(".gitkeep" | ".gitignore" | ".keep"))
}

struct Filled {
    text: Arc<str>,
    uses: Vec<Use>,
    /// It cannot be filled in: a `${` without its end. Compose refuses that wherever it stands.
    broken: Option<Broken>,
}

/// What lies beside the file: its repository, as far as somebody has looked into it.
#[derive(Clone, Copy)]
pub(crate) struct Beside<'b> {
    pub repository: &'b Repository,
    pub files: &'b Files,
    /// What a name has whatever a file with variables says.
    pub settled: Look<'b>,
}

/// Something of the repository that the file asks for.
#[derive(Clone)]
pub(crate) struct Asked {
    /// From the top of the repository.
    pub path: String,
    /// Where a service has it.
    pub target: Option<String>,
    /// It has variables in it.
    pub env: bool,
}

/// What the repository has at a path.
pub(crate) enum Found<'b> {
    File(&'b RepositoryFile),
    /// Its files, by their paths inside of it.
    Folder(Vec<(&'b str, &'b RepositoryFile)>),
    Nothing,
}

/// Reads one file, and gathers what is to be said about it.
pub(crate) struct Reader<'t, 'v> {
    pub tree: &'t Tree,
    pub values: &'v Values<'v>,
    pub beside: Option<Beside<'v>>,
    /// The texts with a `$` in them, by their node.
    filled: Vec<Option<Filled>>,
    left: usize,
    /// The service that is being read.
    pub service: Option<Arc<str>>,
    /// The names that mattered since somebody took this list.
    pub uses: Vec<Use>,
    /// The same for what the repository was asked for.
    pub asked: Vec<Asked>,
    pub notes: Vec<Finding>,
    pub errors: Vec<Finding>,
}

impl<'t, 'v> Reader<'t, 'v> {
    /// Fills in the whole file first, as Compose does.
    pub fn new(tree: &'t Tree, values: &'v Values<'v>, beside: Option<Beside<'v>>) -> Result<Self, Finding> {
        let mut left = BYTES_MAX;
        let (mut filled, mut errors) = (Vec::new(), Vec::new());
        for id in tree.ids() {
            filled.push(match tree.value(id) {
                Value::Text(text) if text.contains('$') => match interpolate::fill(text, values, &mut left) {
                    Ok((text, uses)) => {
                        if uses.iter().any(|one| one.name.len() > NAME_MAX) {
                            let message = format!("A name in `${{…}}` has {NAME_MAX} letters at most");
                            let (code, place) = (Code::NotAllowed, Some(tree.place(id)));
                            errors.push(Finding { service: None, key: None, place, code, message });
                        }
                        Some(Filled { text: text.into(), uses, broken: None })
                    }
                    Err(Broken::Long) => return Err(Finding::invalid(tree.place(id), Broken::Long.message())),
                    Err(broken) => Some(Filled { text: "".into(), uses: Vec::new(), broken: Some(broken) }),
                },
                _ => None,
            });
        }
        let (uses, asked, notes) = (Vec::new(), Vec::new(), Vec::new());
        Ok(Self { tree, values, beside, filled, left: BYTES_MAX, service: None, uses, asked, notes, errors })
    }

    pub fn value_of(&self, name: &str) -> Option<Arc<str>> {
        (self.values)(name)
    }

    /// The value of a name that matters. `how`: what it is to the file as long as it has none.
    pub fn value_or_question(&mut self, name: &str, how: How) -> Arc<str> {
        let value = self.value_of(name);
        let how = if value.is_some() { How::Set } else { how };
        self.uses.push(Use { name: name.to_owned(), how });
        value.unwrap_or_else(|| "".into())
    }

    /// What the repository has at a path of the file, for whoever has it at `target`. None: nobody can get that, and
    /// it is said.
    pub fn look(
        &mut self,
        beside: Beside<'v>,
        (named, target): (&str, Option<&str>),
        path: &Path<'_>,
        place: Place,
    ) -> Option<Found<'v>> {
        let repository = beside.repository;
        let Some(at) = repository.path(named) else {
            self.error(Code::OutsideRepository, path, place, "This lies outside of the repository");
            return None;
        };
        let found = match repository.files.get(&at) {
            Some(file) => Found::File(file),
            None => {
                let files: Vec<_> = repository.below(&at).filter(|(path, _)| !keeps_a_folder(path)).collect();
                if files.is_empty() { Found::Nothing } else { Found::Folder(files) }
            }
        };
        let unfit = repository.unfit.get(&at).map(|unfit| match unfit {
            Unfit::TooLarge => "A service can get 64 files of the repository, and 512 KiB in them. This is more",
            Unfit::NoText => "A service gets texts out of the repository, and something here is none",
        });
        self.asked.push(Asked { path: at, target: target.map(Into::into), env: false });
        if let Some(message) = unfit {
            self.error(Code::FileUnfit, path, place, message);
            return None;
        }
        Some(found)
    }

    // -----------------------------------------------------------------------------------------------
    // What is said

    fn finding(&self, code: Code, path: &Path<'_>, place: Place, message: String) -> Finding {
        let key = Some(path.to_string()).filter(|key| !key.is_empty());
        Finding { service: self.service.as_deref().map(shown), key, place: Some(place), code, message }
    }

    pub fn note(&mut self, code: Code, path: &Path<'_>, place: Place, message: impl Into<String>) {
        let finding = self.finding(code, path, place, message.into());
        self.notes.push(finding);
    }

    pub fn error(&mut self, code: Code, path: &Path<'_>, place: Place, message: impl Into<String>) {
        let finding = self.finding(code, path, place, message.into());
        self.errors.push(finding);
    }

    /// What Docker Compose would refuse as well: the file is read no further.
    pub fn refused(&self, path: &Path<'_>, place: Place, message: impl Into<String>) -> Finding {
        self.finding(Code::Invalid, path, place, message.into())
    }

    fn wrong<T>(&self, id: Id, path: &Path<'_>, message: &str) -> Result<T, Finding> {
        Err(self.refused(path, self.tree.place(id), message))
    }

    /// The first text that cannot be filled in and that nobody took as it stands there.
    pub fn whole(&self) -> Result<(), Finding> {
        let broken = |id: Id| Some((id, self.filled[id.index()].as_ref()?.broken?));
        match self.tree.ids().find_map(broken) {
            Some((id, broken)) => Err(Finding::invalid(self.tree.place(id), broken.message())),
            None => Ok(()),
        }
    }

    /// A name for a message. What came out of a `${NAME}` is somebody's value, and is not repeated.
    pub fn quoted(&self, id: Id, name: &str) -> String {
        let filled = |id: Id| self.filled[id.index()].is_some();
        let filled = match self.tree.value(id) {
            Value::Map(map) => map.iter().any(|entry| filled(entry.value)),
            _ => filled(id),
        };
        if filled { "This name".into() } else { format!("`{}`", shown(name)) }
    }

    pub fn unknown(&self, entry: &Entry, path: &Path<'_>) -> Finding {
        self.refused(path, entry.place, "Docker Compose does not know this key")
    }

    // -----------------------------------------------------------------------------------------------
    // What is read

    /// The names inside of a text matter: they are asked for when they have no value.
    pub fn text(&mut self, id: Id, path: &Path<'_>) -> Result<Arc<str>, Finding> {
        let (text, uses) = self.text_apart(id, path)?;
        self.uses.extend(uses);
        Ok(text)
    }

    /// A text and the names inside of it, for whoever decides which of them matter.
    pub fn text_apart(&mut self, id: Id, path: &Path<'_>) -> Result<(Arc<str>, Vec<Use>), Finding> {
        let raw = match self.tree.value(id) {
            Value::Text(raw) => raw,
            Value::Date(_) => return self.wrong(id, path, "This has to be a text. Put quotes around the date"),
            Value::List(_) | Value::Map(_) => return self.wrong(id, path, "This has to be a text"),
            Value::Null => return self.wrong(id, path, "Something is missing here"),
            _ => return self.wrong(id, path, "This has to be a text. Put quotes around it"),
        };
        let (text, uses) = match &self.filled[id.index()] {
            Some(Filled { broken: Some(broken), .. }) => return self.wrong(id, path, broken.message()),
            Some(filled) => (filled.text.clone(), filled.uses.clone()),
            None => (raw.clone(), Vec::new()),
        };
        self.spend(text.len(), id)?;
        Ok((text, uses))
    }

    /// A text as it stands there, with every `${`.
    pub fn as_it_stands(&mut self, id: Id, path: &Path<'_>) -> Result<Arc<str>, Finding> {
        let Value::Text(raw) = self.tree.value(id) else { return self.wrong(id, path, "This has to be a text") };
        self.filled[id.index()] = None;
        self.spend(raw.len(), id)?;
        Ok(raw.clone())
    }

    fn spend(&mut self, bytes: usize, id: Id) -> Result<(), Finding> {
        let long = || Finding::invalid(self.tree.place(id), interpolate::Broken::Long.message());
        self.left = self.left.checked_sub(bytes).ok_or_else(long)?;
        Ok(())
    }

    /// Whether a text waits for the value of a name. What cannot be read in it is no mistake then.
    pub fn waits(&self, id: Id) -> bool {
        let filled = self.filled[id.index()].as_ref();
        filled.is_some_and(|f| f.uses.iter().any(|u| matches!(u.how, How::Missing | How::Required(_))))
    }

    /// Whether a key asks for anything: `privileged: false` and an empty list do not.
    pub fn given(&self, id: Id) -> bool {
        match self.tree.value(id) {
            Value::Null => false,
            Value::Bool(yes) => *yes,
            Value::Int(number) => *number != 0,
            Value::Float(number) => *number != 0.0,
            Value::Date(_) => true,
            Value::List(list) => !list.is_empty(),
            Value::Map(map) => !map.is_empty(),
            Value::Text(raw) => {
                let text = self.filled[id.index()].as_ref().map_or(raw, |f| &f.text);
                !matches!(text.to_ascii_lowercase().as_str(), "" | "false" | "no" | "off" | "n" | "0")
            }
        }
    }

    /// A text or a number, as a text.
    pub fn text_or_number(&mut self, id: Id, path: &Path<'_>) -> Result<Arc<str>, Finding> {
        match self.tree.value(id) {
            Value::Int(number) => Ok(number.to_string().into()),
            Value::Float(number) => Ok(float_text(*number).into()),
            _ => self.text(id, path),
        }
    }

    /// What Compose writes into the environment for a value. None: there is none.
    pub fn plain(&mut self, id: Id, path: &Path<'_>) -> Result<Option<Arc<str>>, Finding> {
        match self.tree.value(id) {
            Value::Null => Ok(None),
            Value::Bool(yes) => Ok(Some(if *yes { "true" } else { "false" }.into())),
            Value::Date(date) => Ok(Some(date.clone())),
            _ => self.text_or_number(id, path).map(Some),
        }
    }

    /// None: it waits for the value of a name. The same below.
    pub fn yes(&mut self, id: Id, path: &Path<'_>) -> Result<Option<bool>, Finding> {
        if let Value::Bool(yes) = self.tree.value(id) {
            return Ok(Some(*yes));
        }
        if let Value::Text(_) = self.tree.value(id) {
            match self.text(id, path)?.to_ascii_lowercase().as_str() {
                "true" | "y" | "yes" | "on" => return Ok(Some(true)),
                "false" | "n" | "no" | "off" => return Ok(Some(false)),
                _ if self.waits(id) => return Ok(None),
                _ => {}
            }
        }
        self.wrong(id, path, "This is either `true` or `false`")
    }

    /// Reads a text by `of`, or takes the number that stands there.
    fn number<T>(
        &mut self,
        id: Id,
        path: &Path<'_>,
        message: &str,
        whole: impl FnOnce(i128) -> Option<T>,
        of: impl FnOnce(&str) -> Option<T>,
    ) -> Result<Option<T>, Finding> {
        let found = match self.tree.value(id) {
            Value::Int(number) => whole(*number),
            Value::Text(_) => {
                let found = of(&self.text(id, path)?);
                if found.is_none() && self.waits(id) {
                    return Ok(None);
                }
                found
            }
            _ => None,
        };
        if found.is_some() { Ok(found) } else { self.wrong(id, path, message) }
    }

    pub fn integer(&mut self, id: Id, path: &Path<'_>) -> Result<Option<i64>, Finding> {
        self.number(id, path, "This has to be a whole number", |n| n.try_into().ok(), |text| text.parse().ok())
    }

    /// A number of CPUs.
    pub fn decimal(&mut self, id: Id, path: &Path<'_>) -> Result<Option<f64>, Finding> {
        if let Value::Float(number) = self.tree.value(id) {
            return Ok(Some(*number));
        }
        let of = |text: &str| text.parse().ok().filter(|n: &f64| n.is_finite() && *n >= 0.0);
        self.number(id, path, "This has to be a number", |n| Some(n as f64), of)
    }

    pub fn bytes(&mut self, id: Id, path: &Path<'_>) -> Result<Option<i64>, Finding> {
        let message = "This has to be a size, such as `512m`";
        let bytes = self.number(id, path, message, |n| n.try_into().ok(), units::bytes)?;
        if bytes.is_some_and(|b| b < 0) { self.wrong(id, path, message) } else { Ok(bytes) }
    }

    /// In nanoseconds.
    pub fn duration(&mut self, id: Id, path: &Path<'_>) -> Result<Option<i64>, Finding> {
        self.number(id, path, "This has to be a time with its unit, such as `30s`", |_| None, units::duration)
    }

    pub fn list(&self, id: Id, path: &Path<'_>) -> Result<&'t [Id], Finding> {
        match self.tree.value(id) {
            Value::List(list) => Ok(list),
            Value::Null => self.wrong(id, path, "A list is missing here. Take the key out when it stands for nothing"),
            _ => self.wrong(id, path, "This has to be a list, each line with `- `"),
        }
    }

    pub fn map(&self, id: Id, path: &Path<'_>) -> Result<&'t [Entry], Finding> {
        match self.tree.value(id) {
            Value::Map(map) => Ok(map),
            Value::Null => self.wrong(
                id,
                path,
                "Keys are missing here, one step further in. Take this one out when it stands for nothing",
            ),
            _ => self.wrong(id, path, "This has to be `key: value`"),
        }
    }

    /// Refuses a list in which the same text stands twice.
    pub fn once(&self, id: Id, path: &Path<'_>) -> Result<(), Finding> {
        let Value::List(list) = self.tree.value(id) else { return Ok(()) };
        let mut known = HashSet::new();
        for (n, item) in list.iter().enumerate() {
            let Value::Text(raw) = self.tree.value(*item) else { continue };
            if !known.insert(self.filled[item.index()].as_ref().map_or(raw, |f| &f.text)) {
                return self.wrong(*item, &path.item(n), "This stands here twice");
            }
        }
        Ok(())
    }

    pub fn texts(&mut self, id: Id, path: &Path<'_>) -> Result<Vec<(Id, Arc<str>)>, Finding> {
        let list = self.list(id, path)?;
        list.iter().enumerate().map(|(n, item)| Ok((*item, self.text(*item, &path.item(n))?))).collect()
    }

    /// `dns: 1.1.1.1` is as good as a list of one.
    pub fn text_or_texts(&mut self, id: Id, path: &Path<'_>) -> Result<Vec<(Id, Arc<str>)>, Finding> {
        if let Value::Text(_) = self.tree.value(id) {
            return Ok(vec![(id, self.text(id, path)?)]);
        }
        self.texts(id, path)
    }
}
