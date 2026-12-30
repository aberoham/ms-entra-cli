//! The `entra device` command: the devices registered in the directory,
//! with when each last signed in, so stale ones can be found. It only
//! reads; Microsoft Graph offers no delegated permission narrow enough for
//! this tool to disable or delete a device.

use std::io::Write;

use clap::{Args, Subcommand};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::error::{EntraError, Result};
use crate::graph::{Access, GraphClient};
use crate::model::{null_to_default, wrap_text};
use crate::output::{
    columns, sanitize, write_pretty_json, write_rows, OutputFormat, OutputOptions,
};

const READ: Access = Access {
    action: "read devices",
    scope: "Device.Read.All",
    remedy: "Have an administrator grant it, then run 'entra auth refresh --devices' (or sign in again with 'entra auth login --directory --devices')",
};

#[derive(Debug, Clone, Args)]
pub struct DeviceArgs {
    #[command(subcommand)]
    pub command: DeviceCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum DeviceCommand {
    #[command(
        about = "List the devices in the directory, with when each last signed in",
        long_about = "\
List the devices registered in or joined to the directory, with operating \
system, how each is joined, whether it is enabled and when it last signed \
in. Microsoft Entra updates that time only every few days, so treat it as \
approximate.

--stale-days keeps the devices that last signed in more than that many days \
ago, or never; they are the usual candidates for clean-up, which is done in \
the Entra admin centre or Intune.

Needs Device.Read.All: sign in with 'entra auth login --directory \
--devices'.",
        after_help = "\
Examples:
  entra device list
  entra device list --stale-days 90
  entra device list --disabled --json"
    )]
    List {
        #[arg(
            long,
            value_name = "DAYS",
            help = "Only devices that last signed in more than this many days ago, or never"
        )]
        stale_days: Option<u32>,
        #[arg(long, help = "Only devices that are disabled")]
        disabled: bool,
    },
}

impl DeviceCommand {
    pub fn validate(&self) -> Result<()> {
        let Self::List { stale_days, .. } = self;
        if *stale_days == Some(0) {
            return Err(EntraError::message(
                "--stale-days takes a number of days from 1 up",
            ));
        }
        Ok(())
    }

    pub fn columns(&self) -> Option<&'static [&'static str]> {
        Some(columns::DEVICES)
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Device {
    #[serde(default, deserialize_with = "null_to_default")]
    id: String,
    #[serde(default, deserialize_with = "null_to_default")]
    device_id: String,
    #[serde(default, deserialize_with = "null_to_default")]
    display_name: String,
    #[serde(default, deserialize_with = "null_to_default")]
    operating_system: String,
    #[serde(default, deserialize_with = "null_to_default")]
    operating_system_version: String,
    #[serde(default, deserialize_with = "null_to_default")]
    trust_type: String,
    #[serde(default)]
    account_enabled: Option<bool>,
    #[serde(default)]
    is_managed: Option<bool>,
    #[serde(default)]
    is_compliant: Option<bool>,
    #[serde(default, deserialize_with = "null_to_default")]
    approximate_last_sign_in_date_time: String,
    #[serde(default, deserialize_with = "null_to_default")]
    registration_date_time: String,
}

/// One device.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceRow {
    pub id: String,
    pub device_id: String,
    pub display_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub operating_system: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub operating_system_version: String,
    /// `joined`, `hybrid` or `registered`, from Graph's `trustType`.
    pub join: String,
    pub account_enabled: Option<bool>,
    pub is_managed: Option<bool>,
    pub is_compliant: Option<bool>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub approximate_last_sign_in_date_time: String,
    /// Whole days since the last sign-in; absent when Graph gave no time.
    pub days_since_sign_in: Option<i64>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub registration_date_time: String,
}

/// Whole days from `when` until `now`, rounded down and never negative.
/// `None` when Graph gave no time.
fn days_since(now: Timestamp, when: &str) -> Option<i64> {
    let then: Timestamp = when.parse().ok()?;
    Some(
        (now.as_second() - then.as_second())
            .div_euclid(86_400)
            .max(0),
    )
}

fn join(trust_type: &str) -> String {
    match trust_type {
        "AzureAd" => "joined".to_owned(),
        "ServerAd" => "hybrid".to_owned(),
        "Workplace" => "registered".to_owned(),
        other => other.to_owned(),
    }
}

pub async fn run_device(
    mut writer: impl Write,
    output: &OutputOptions,
    graph: &GraphClient,
    command: &DeviceCommand,
    now: Timestamp,
) -> Result<()> {
    let DeviceCommand::List {
        stale_days,
        disabled,
    } = command;
    let devices: Vec<Device> = graph
        .read_list(
            &["devices"],
            &[
                (
                    "$select",
                    "id,deviceId,displayName,operatingSystem,operatingSystemVersion,trustType,accountEnabled,isManaged,isCompliant,approximateLastSignInDateTime,registrationDateTime",
                ),
                ("$top", "999"),
            ],
            None,
            READ,
        )
        .await?;
    let mut rows: Vec<DeviceRow> = devices
        .into_iter()
        .map(|device| DeviceRow {
            days_since_sign_in: days_since(now, &device.approximate_last_sign_in_date_time),
            join: join(&device.trust_type),
            id: device.id,
            device_id: device.device_id,
            display_name: device.display_name,
            operating_system: device.operating_system,
            operating_system_version: device.operating_system_version,
            account_enabled: device.account_enabled,
            is_managed: device.is_managed,
            is_compliant: device.is_compliant,
            approximate_last_sign_in_date_time: device.approximate_last_sign_in_date_time,
            registration_date_time: device.registration_date_time,
        })
        .filter(|row| !*disabled || row.account_enabled == Some(false))
        // To the second: a device last seen 90 days and an hour ago is
        // stale for `--stale-days 90`.
        .filter(|row| {
            let Some(days) = stale_days else { return true };
            match row.approximate_last_sign_in_date_time.parse::<Timestamp>() {
                Ok(seen) => now.as_second() - seen.as_second() > i64::from(*days) * 86_400,
                // No sign-in Graph can tell us of, or a time that cannot
                // be read: it cannot be shown to be in use, so it is kept.
                Err(_) => true,
            }
        })
        .collect();
    // The longest silent first, with the ones that never signed in ahead.
    rows.sort_by(|a, b| {
        (
            b.days_since_sign_in.unwrap_or(i64::MAX),
            a.display_name.to_lowercase(),
        )
            .cmp(&(
                a.days_since_sign_in.unwrap_or(i64::MAX),
                b.display_name.to_lowercase(),
            ))
    });
    if output.format == OutputFormat::Json {
        let value = output.wrapped_rows_json_value(&rows, |row, id| DeviceRow {
            display_name: wrap_text(&row.display_name, id),
            ..row.clone()
        })?;
        return write_pretty_json(writer, &value);
    }
    if rows.is_empty() && output.format == OutputFormat::Table {
        writeln!(writer, "No device matches.")?;
        return Ok(());
    }
    let flag = |value: Option<bool>| match value {
        Some(true) => "yes".to_owned(),
        Some(false) => "no".to_owned(),
        None => String::new(),
    };
    let table: Vec<Vec<String>> = rows
        .iter()
        .map(|row| {
            vec![
                sanitize(&row.display_name),
                sanitize(&row.operating_system),
                sanitize(&row.operating_system_version),
                sanitize(&row.join),
                flag(row.account_enabled),
                sanitize(&row.approximate_last_sign_in_date_time),
                row.days_since_sign_in
                    .map(|days| days.to_string())
                    .unwrap_or_default(),
                sanitize(&row.id),
            ]
        })
        .collect();
    write_rows(&mut writer, output, columns::DEVICES, &table)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::{json, Value};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::change::testing::options;

    #[tokio::test]
    async fn devices_are_listed_longest_silent_first_and_stale_ones_can_be_picked() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/devices"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": [
                { "id": "00000000-0000-4000-8000-0000000000f1", "deviceId": "00000000-0000-4000-8000-0000000000f4",
                  "displayName": "LAPTOP-NEW", "operatingSystem": "Windows", "operatingSystemVersion": "10.0.26100",
                  "trustType": "AzureAd", "accountEnabled": true,
                  "approximateLastSignInDateTime": "2026-12-29T12:00:00Z" },
                { "id": "00000000-0000-4000-8000-0000000000f2", "displayName": "OLD\u{7}PHONE", "operatingSystem": "iOS",
                  "trustType": "Workplace", "accountEnabled": false,
                  "approximateLastSignInDateTime": "2026-06-30T12:00:00Z" },
                { "id": "00000000-0000-4000-8000-0000000000f3", "displayName": "NEVER", "operatingSystem": null,
                  "trustType": "ServerAd", "accountEnabled": true, "approximateLastSignInDateTime": null }
            ]})))
            .mount(&server)
            .await;
        let graph = GraphClient::new("token", Duration::from_secs(5), false)
            .unwrap()
            .with_base_url(format!("{}/v1.0/", server.uri()).parse().unwrap());
        let now: Timestamp = "2026-12-30T12:00:00Z".parse().unwrap();
        let all = DeviceCommand::List {
            stale_days: None,
            disabled: false,
        };
        let mut written = Vec::new();
        run_device(
            &mut written,
            &options(OutputFormat::Plain),
            &graph,
            &all,
            now,
        )
        .await
        .unwrap();
        assert_eq!(
            String::from_utf8(written).unwrap(),
            "NEVER\t\t\thybrid\tyes\t\t\t00000000-0000-4000-8000-0000000000f3\n\
             OLDPHONE\tiOS\t\tregistered\tno\t2026-06-30T12:00:00Z\t183\t00000000-0000-4000-8000-0000000000f2\n\
             LAPTOP-NEW\tWindows\t10.0.26100\tjoined\tyes\t2026-12-29T12:00:00Z\t1\t00000000-0000-4000-8000-0000000000f1\n"
        );
        let stale = DeviceCommand::List {
            stale_days: Some(90),
            disabled: false,
        };
        let mut written = Vec::new();
        run_device(
            &mut written,
            &options(OutputFormat::Json),
            &graph,
            &stale,
            now,
        )
        .await
        .unwrap();
        let value: Value = serde_json::from_slice(&written).unwrap();
        assert_eq!(value["count"], 2);
        assert_eq!(value["results"][1]["daysSinceSignIn"], 183);
        // To the second: a day and a second after the last sign-in the
        // newest laptop is stale for one day, and exactly a day after it
        // is not. The one that never signed in stays in both.
        for (at, count) in [("2026-12-30T12:00:01Z", 3), ("2026-12-30T12:00:00Z", 2)] {
            let one_day = DeviceCommand::List {
                stale_days: Some(1),
                disabled: false,
            };
            let mut written = Vec::new();
            run_device(
                &mut written,
                &options(OutputFormat::Json),
                &graph,
                &one_day,
                at.parse().unwrap(),
            )
            .await
            .unwrap();
            let value: Value = serde_json::from_slice(&written).unwrap();
            assert_eq!(value["count"], count, "{at}");
        }
        let zero = DeviceCommand::List {
            stale_days: Some(0),
            disabled: false,
        };
        assert!(zero.validate().is_err());
    }
}
