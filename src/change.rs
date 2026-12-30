//! What the commands that change the directory share: the `--yes` and
//! `--dry-run` flags, the confirmation, the report and what to make of the
//! answer to the one request each of them sends.

use std::io::{self, BufRead, IsTerminal, Write};

use clap::Args;
use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};
use serde_json::Value;

use crate::error::{EntraError, Result};
use crate::graph::WriteOutcome;
use crate::output::{write_plain_record, write_pretty_json, OutputFormat, OutputOptions};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Args)]
pub struct WriteFlags {
    #[arg(
        long,
        help = "Do not ask for confirmation; needed with --no-input and when standard input is not a terminal"
    )]
    pub yes: bool,
    #[arg(
        long,
        help = "Make every read and check and show what would be sent, and send nothing"
    )]
    pub dry_run: bool,
}

impl WriteFlags {
    /// Whether the command would stop to ask a person.
    pub fn needs_confirmation(self) -> bool {
        !self.yes && !self.dry_run
    }
}

/// What `--no-write` and `--no-input` need to know of a command that
/// changes the directory, before any account lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gate {
    /// The command as typed after `entra`.
    pub command: &'static str,
    /// What it does to the tenant, to complete "which ...".
    pub effect: &'static str,
    pub flags: WriteFlags,
}

/// Asks a person to confirm a change by typing a word.
pub trait Confirm {
    /// Shows `prompt` and returns the line typed, trimmed.
    fn ask(&mut self, prompt: &str) -> Result<String>;
}

/// Confirmation on the terminal: the prompt goes to standard error, so it
/// never lands in JSON or plain output.
pub struct TerminalConfirm;

impl Confirm for TerminalConfirm {
    fn ask(&mut self, prompt: &str) -> Result<String> {
        if !io::stdin().is_terminal() {
            return Err(EntraError::message(
                "this command asks for confirmation and standard input is not a terminal; pass --yes to confirm, or --dry-run to send nothing",
            ));
        }
        let mut stderr = io::stderr();
        write!(stderr, "{prompt}")?;
        stderr.flush()?;
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line)?;
        Ok(line.trim().to_owned())
    }
}

/// Asks for `word` unless `--yes` was given. `plan` completes "About to";
/// `note`, when not empty, is a line on what the change brings with it.
pub fn confirm(
    confirm: &mut dyn Confirm,
    flags: WriteFlags,
    plan: &str,
    note: &str,
    word: &str,
    word_is: &str,
) -> Result<()> {
    if flags.yes {
        return Ok(());
    }
    // An empty word would be matched by pressing Enter, or by the end of
    // input, so a missing name must never be what is asked for.
    if word.trim().is_empty() {
        return Err(EntraError::message(format!(
            "Graph returned no value for {word_is}, which this command asks you to type, so it cannot ask for confirmation. Nothing was sent; pass --yes to confirm without the question, or --dry-run to see what would be sent"
        )));
    }
    let note = if note.is_empty() {
        String::new()
    } else {
        format!("{note}\n")
    };
    let typed = confirm.ask(&format!(
        "About to {plan}.\n{note}Type {word_is} to continue: "
    ))?;
    if typed.eq_ignore_ascii_case(word.trim()) {
        Ok(())
    } else {
        Err(EntraError::message("not confirmed, so nothing was sent"))
    }
}

/// The permission a refused change needs, for the error that names it.
#[derive(Debug, Clone, Copy)]
pub struct Needs {
    /// What was attempted, to complete "not permitted to".
    pub attempt: &'static str,
    pub scope: &'static str,
    pub remedy: &'static str,
}

/// What the one request came to, once the cases that changed nothing have
/// become errors.
#[derive(Debug)]
pub enum Sent {
    /// Graph confirmed the change, with this answer.
    Done(Value),
    /// No usable answer: the change may or may not have been made.
    Unknown(String),
}

/// Turns the outcome of the one request into an error when nothing was
/// changed, and passes on a success or an unknown outcome.
pub fn sent(outcome: WriteOutcome, needs: Needs) -> Result<Sent> {
    match outcome {
        WriteOutcome::Done(answer) => Ok(Sent::Done(answer)),
        WriteOutcome::Unknown { reason } => Ok(Sent::Unknown(reason)),
        WriteOutcome::NotSent(error) => {
            Err(error.context("the request could not be sent, so nothing was changed"))
        }
        WriteOutcome::Refused(error) if error.is_access_refusal() => {
            Err(error.access_refused(needs.attempt, needs.scope, needs.remedy))
        }
        WriteOutcome::Refused(error) => {
            Err(error.context("Graph refused the request, so nothing was changed"))
        }
    }
}

/// What a change command reports: `action`, `outcome` and what it acted on,
/// in the order given. `outcome` is `dry-run` until the change is made.
#[derive(Debug, Clone, PartialEq)]
pub struct ChangeReport {
    fields: Vec<(&'static str, Value)>,
    /// The fields that hold directory text, for `--wrap-untrusted`.
    untrusted: Vec<&'static str>,
}

impl Serialize for ChangeReport {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.fields.len()))?;
        for (name, value) in &self.fields {
            map.serialize_entry(name, value)?;
        }
        map.end()
    }
}

impl ChangeReport {
    pub fn new(action: &'static str) -> Self {
        Self {
            fields: vec![
                ("action", Value::from(action)),
                ("outcome", Value::from("dry-run")),
            ],
            untrusted: Vec::new(),
        }
    }

    /// Adds an id, an address or another value that is not directory text.
    pub fn field(mut self, name: &'static str, value: impl Into<Value>) -> Self {
        self.fields.push((name, value.into()));
        self
    }

    /// Adds a name or other text that someone in the directory chose.
    pub fn text(mut self, name: &'static str, value: &str) -> Self {
        self.fields.push((name, Value::from(value)));
        self.untrusted.push(name);
        self
    }

    /// Adds a list of texts that someone in the directory chose, such as
    /// the redirect addresses of an application or the names of an API's
    /// permissions. `--wrap-untrusted` marks each one.
    pub fn texts(
        mut self,
        name: &'static str,
        values: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        let values: Vec<Value> = values
            .into_iter()
            .map(|value| Value::from(value.into()))
            .collect();
        self.fields.push((name, Value::Array(values)));
        self.untrusted.push(name);
        self
    }

    /// Sets a field, adding it when the report has none of that name.
    pub fn set(&mut self, name: &'static str, value: impl Into<Value>) {
        let value = value.into();
        match self.fields.iter_mut().find(|(field, _)| *field == name) {
            Some(field) => field.1 = value,
            None => self.fields.push((name, value)),
        }
    }

    /// Takes a field out again, such as a warning that no longer applies.
    pub fn unset(&mut self, name: &'static str) {
        self.fields.retain(|(field, _)| *field != name);
    }

    pub fn wrap_untrusted(&self, id: &str) -> Self {
        let mut out = self.clone();
        let mark = |value: &mut Value| {
            if let Some(text) = value.as_str().filter(|text| !text.is_empty()) {
                *value = Value::from(format!("[UNTRUSTED:{id}]{text}[/UNTRUSTED:{id}]"));
            }
        };
        for (name, value) in &mut out.fields {
            if !self.untrusted.contains(name) {
                continue;
            }
            match value {
                Value::Array(items) => items.iter_mut().for_each(mark),
                other => mark(other),
            }
        }
        out
    }

    /// Writes the report: `sentence` for a table, the fields otherwise.
    pub fn write(
        &self,
        mut writer: impl Write,
        output: &OutputOptions,
        sentence: &str,
    ) -> Result<()> {
        match output.format {
            OutputFormat::Json => {
                let value = output.wrapped_json_value(self, Self::wrap_untrusted)?;
                write_pretty_json(writer, &value)
            }
            OutputFormat::Plain => write_plain_record(
                writer,
                self.fields.iter().map(|(name, value)| (*name, value)),
            ),
            OutputFormat::Table => {
                writeln!(writer, "{sentence}")?;
                Ok(())
            }
        }
    }
}

/// The error for a change whose answer was lost. `action` holds object ids
/// only, never a name.
pub fn unknown(action: String, reason: String, advice: &'static str) -> EntraError {
    EntraError::WriteOutcomeUnknown {
        action,
        reason,
        advice,
    }
}

#[cfg(test)]
pub mod testing {
    //! A confirmation that answers from a list, for tests.
    use super::*;

    pub struct Typed(pub Vec<&'static str>, pub Vec<String>);

    impl Confirm for Typed {
        fn ask(&mut self, prompt: &str) -> Result<String> {
            self.1.push(prompt.to_owned());
            Ok(self.0.remove(0).to_owned())
        }
    }

    pub fn nobody() -> Typed {
        Typed(Vec::new(), Vec::new())
    }

    pub fn options(format: OutputFormat) -> OutputOptions {
        OutputOptions {
            format,
            select: String::new(),
            results_only: false,
            wrap_untrusted: false,
            lookup: None,
            account: None,
            announced: Default::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::testing::*;
    use super::*;

    #[test]
    fn a_report_keeps_its_order_in_plain_and_marks_only_directory_text() {
        let mut report = ChangeReport::new("disable")
            .field("userId", "00000000-0000-4000-8000-000000000001")
            .text("displayName", "Morgan\tExample")
            .field("userPrincipalName", "morgan@example.test");
        report.set("outcome", "disabled");
        let mut plain = Vec::new();
        report
            .write(&mut plain, &options(OutputFormat::Plain), "unused")
            .unwrap();
        assert_eq!(
            String::from_utf8(plain).unwrap(),
            "action\tdisable\noutcome\tdisabled\nuserId\t00000000-0000-4000-8000-000000000001\ndisplayName\tMorgan Example\nuserPrincipalName\tmorgan@example.test\n"
        );
        let wrapped = serde_json::to_value(report.wrap_untrusted("abc")).unwrap();
        assert_eq!(
            wrapped,
            json!({
                "action": "disable",
                "outcome": "disabled",
                "userId": "00000000-0000-4000-8000-000000000001",
                "displayName": "[UNTRUSTED:abc]Morgan\tExample[/UNTRUSTED:abc]",
                "userPrincipalName": "morgan@example.test"
            })
        );
        let mut table = Vec::new();
        report
            .write(
                &mut table,
                &options(OutputFormat::Table),
                "Disabled Morgan.",
            )
            .unwrap();
        assert_eq!(table, b"Disabled Morgan.\n");
    }

    #[test]
    fn confirmation_takes_the_word_asked_for_and_yes_skips_it() {
        let ask = WriteFlags::default();
        let mut right = Typed(vec!["YES"], Vec::new());
        confirm(
            &mut right,
            ask,
            "disable X",
            "They can no longer sign in.",
            "yes",
            "yes",
        )
        .unwrap();
        assert_eq!(
            right.1[0],
            "About to disable X.\nThey can no longer sign in.\nType yes to continue: "
        );
        let mut wrong = Typed(vec!["y"], Vec::new());
        let error = confirm(&mut wrong, ask, "disable X", "", "yes", "yes").unwrap_err();
        assert!(error.to_string().contains("nothing was sent"));
        let flags = WriteFlags {
            yes: true,
            dry_run: false,
        };
        let mut unasked = nobody();
        confirm(&mut unasked, flags, "disable X", "", "yes", "yes").unwrap();
        assert!(unasked.1.is_empty());
    }

    #[test]
    fn a_refusal_and_a_request_not_sent_change_nothing_and_say_so() {
        let needs = Needs {
            attempt: "disable an account",
            scope: "User.EnableDisableAccount.All",
            remedy: "Run 'entra auth refresh --users-write'",
        };
        let denied = EntraError::from_graph(
            403,
            br#"{"error":{"code":"Authorization_RequestDenied","message":"no"}}"#,
        );
        let error = sent(WriteOutcome::Refused(denied), needs).unwrap_err();
        assert!(error.to_string().contains("User.EnableDisableAccount.All"));
        let bad = EntraError::from_graph(
            400,
            br#"{"error":{"code":"Request_BadRequest","message":"no"}}"#,
        );
        let error = sent(WriteOutcome::Refused(bad), needs).unwrap_err();
        assert!(error.to_string().contains("nothing was changed"));
        assert_eq!(error.metadata(), ("Request_BadRequest", 400));
        assert!(matches!(
            sent(WriteOutcome::Unknown { reason: "x".into() }, needs),
            Ok(Sent::Unknown(_))
        ));
        assert!(matches!(
            sent(WriteOutcome::Done(Value::Null), needs),
            Ok(Sent::Done(Value::Null))
        ));
    }

    #[test]
    fn a_list_of_directory_texts_is_marked_one_by_one() {
        let report = ChangeReport::new("app-update")
            .field("changed", vec!["web"])
            .texts("redirectUris", ["https://one.example.test/cb", ""]);
        let wrapped = serde_json::to_value(report.wrap_untrusted("m1")).unwrap();
        assert_eq!(
            wrapped["redirectUris"],
            json!([
                "[UNTRUSTED:m1]https://one.example.test/cb[/UNTRUSTED:m1]",
                ""
            ])
        );
        assert_eq!(wrapped["changed"], json!(["web"]));
    }

    #[test]
    fn an_empty_confirmation_word_is_refused_and_never_asked() {
        let ask = WriteFlags::default();
        for word in ["", "  "] {
            let mut typed = Typed(vec![""], Vec::new());
            let error = confirm(
                &mut typed,
                ask,
                "delete X",
                "",
                word,
                "the person's sign-in name",
            )
            .unwrap_err();
            assert!(error.to_string().contains("Nothing was sent"), "{error}");
            assert!(typed.1.is_empty());
        }
    }
}
