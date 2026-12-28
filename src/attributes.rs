use crate::error::{EntraError, Result};

#[derive(Debug, Clone, Copy)]
pub struct AttributeGroup {
    pub name: &'static str,
    pub description: &'static str,
    pub properties: &'static [&'static str],
}

pub const SIGN_IN_ACTIVITY_GROUP: AttributeGroup = AttributeGroup {
    name: "signinactivity",
    description: "Last sign-in, requiring AuditLog.Read.All and a P1/P2 licence",
    properties: &["signInActivity"],
};

pub const ATTRIBUTE_GROUPS: &[AttributeGroup] = &[
    AttributeGroup {
        name: "identity",
        description: "Who the account is and how it is named",
        properties: &[
            "id", "displayName", "givenName", "surname", "mailNickname",
            "userPrincipalName", "userType", "preferredLanguage", "securityIdentifier",
        ],
    },
    AttributeGroup {
        name: "addresses",
        description: "Every email address and telephone number on the record",
        properties: &[
            "mail", "otherMails", "proxyAddresses", "imAddresses", "businessPhones",
            "mobilePhone", "faxNumber",
        ],
    },
    AttributeGroup {
        name: "organisation",
        description: "Where the person sits in the business",
        properties: &[
            "jobTitle", "department", "companyName", "employeeId", "employeeType",
            "employeeHireDate", "employeeLeaveDateTime", "employeeOrgData", "officeLocation",
        ],
    },
    AttributeGroup {
        name: "location",
        description: "Physical and licensing location",
        properties: &[
            "streetAddress", "city", "state", "postalCode", "country", "usageLocation",
            "preferredDataLocation",
        ],
    },
    AttributeGroup {
        name: "account",
        description: "Account lifecycle and state",
        properties: &[
            "accountEnabled", "createdDateTime", "deletedDateTime", "creationType",
            "externalUserState", "externalUserStateChangeDateTime", "isResourceAccount",
            "showInAddressList", "ageGroup", "consentProvidedForMinor",
            "legalAgeGroupClassification",
        ],
    },
    AttributeGroup {
        name: "credentials",
        description: "Password and session state, useful for offboarding checks",
        properties: &[
            "lastPasswordChangeDateTime", "passwordPolicies",
            "refreshTokensValidFromDateTime", "signInSessionsValidFromDateTime",
        ],
    },
    AttributeGroup {
        name: "onpremises",
        description: "Values synchronised from on-premises Active Directory, which is where the manager data is supposed to originate",
        properties: &[
            "onPremisesSamAccountName", "onPremisesUserPrincipalName",
            "onPremisesDomainName", "onPremisesDistinguishedName",
            "onPremisesSecurityIdentifier", "onPremisesSyncEnabled",
            "onPremisesLastSyncDateTime", "onPremisesImmutableId",
            "onPremisesExtensionAttributes", "onPremisesProvisioningErrors",
        ],
    },
];

pub fn all_properties() -> Vec<&'static str> {
    ATTRIBUTE_GROUPS
        .iter()
        .flat_map(|group| group.properties.iter().copied())
        .collect()
}

/// The properties of the named groups, each once, in the order the groups
/// are defined, not the order they were named in. A headerless export has
/// only position to tell its columns apart, so the order must not depend on
/// how the command was typed.
pub fn group_properties(names: &[String]) -> Result<Vec<&'static str>> {
    let every_group = || {
        ATTRIBUTE_GROUPS
            .iter()
            .chain(std::iter::once(&SIGN_IN_ACTIVITY_GROUP))
    };
    let wanted: Vec<_> = names
        .iter()
        .map(|raw| raw.trim().to_ascii_lowercase())
        .collect();
    let unknown: Vec<_> = names
        .iter()
        .zip(&wanted)
        .filter(|(_, name)| every_group().all(|group| group.name != name.as_str()))
        .map(|(raw, _)| raw.as_str())
        .collect();
    if unknown.is_empty() {
        let mut properties = Vec::new();
        for group in every_group().filter(|group| wanted.iter().any(|name| name == group.name)) {
            for property in group.properties {
                if !properties.contains(property) {
                    properties.push(*property);
                }
            }
        }
        return Ok(properties);
    }
    let mut valid: Vec<_> = ATTRIBUTE_GROUPS.iter().map(|group| group.name).collect();
    valid.push(SIGN_IN_ACTIVITY_GROUP.name);
    valid.sort_unstable();
    Err(EntraError::message(format!(
        "unknown attribute group(s): {} (available: {})",
        unknown.join(", "),
        valid.join(", ")
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_group_name_is_refused() {
        for names in [
            vec![String::new()],
            vec!["  ".to_owned()],
            vec!["identity".to_owned(), String::new()],
        ] {
            let error = group_properties(&names).unwrap_err().to_string();
            assert!(
                error.contains("unknown attribute group"),
                "{names:?}: {error}"
            );
        }
    }

    #[test]
    fn all_properties_excludes_navigation_properties() {
        let properties = all_properties();
        assert!(properties.contains(&"proxyAddresses"));
        for navigation in ["manager", "directReports", "memberOf"] {
            assert!(!properties.contains(&navigation));
        }
    }

    #[test]
    fn groups_come_in_defined_order_once_however_they_are_named() {
        let named = |names: &[&str]| {
            group_properties(
                &names
                    .iter()
                    .map(|name| (*name).to_owned())
                    .collect::<Vec<_>>(),
            )
            .unwrap()
        };
        let (first, second) = (ATTRIBUTE_GROUPS[0].name, ATTRIBUTE_GROUPS[1].name);
        let forward = named(&[first, second]);
        assert_eq!(named(&[second, first]), forward);
        assert_eq!(
            named(&[second, first, second, &first.to_uppercase()]),
            forward
        );
        assert_eq!(forward[0], ATTRIBUTE_GROUPS[0].properties[0]);
        let mut unique = forward.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), forward.len());
        assert_eq!(
            named(&[SIGN_IN_ACTIVITY_GROUP.name, first]).last(),
            SIGN_IN_ACTIVITY_GROUP.properties.last()
        );
    }

    #[test]
    fn unknown_groups_name_the_valid_choices() {
        let error = group_properties(&["identitty".into()]).unwrap_err();
        assert!(error.to_string().contains("identity"));
        assert!(error.to_string().contains("identitty"));
    }
}
