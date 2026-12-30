//! What the integration guide tells applications to write into their `Cargo.toml`.

const GUIDE: &str = include_str!("../../../../docs/integration.md");

/// The features of one line: the quoted names inside `features = [...]`.
fn features(line: &str) -> Option<Vec<&str>> {
    let (_, list) = line.split_once("features = [")?;
    let (list, _) = list.split_once(']')?;
    Some(list.split('"').skip(1).step_by(2).collect())
}

/// The workspace line of step 1 turns the default features off, so a line that serves requests
/// has to name a sign-in method itself.
#[test]
fn every_server_line_names_a_sign_in_method() {
    const METHODS: [&str; 10] = [
        "password",
        "email",
        "microsoft",
        "oidc",
        "google",
        "apple",
        "okta",
        "auth0",
        "passkey",
        "forward",
    ];
    let mut checked = 0;
    for line in GUIDE.lines().filter(|line| line.starts_with("rsauth = ")) {
        let Some(features) = features(line) else {
            continue;
        };
        if features.contains(&"postgres") {
            checked += 1;
            assert!(
                features.iter().any(|feature| METHODS.contains(feature)),
                "no sign-in method: {line}"
            );
        }
    }
    assert!(checked >= 3, "the guide has its server lines");
}
