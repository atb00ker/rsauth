//! The API description names the statuses the routes send.

use std::fs;
use std::path::Path;

/// Codes that `AuthError::status` sends with `401`: a client asks for the second factor there.
const SECOND_FACTOR: [&str; 2] = ["STEP_UP_REQUIRED", "MFA_ENROLLMENT_REQUIRED"];

/// Codes that `AuthError::status` sends with `403`.
const FORBIDDEN: [&str; 6] = [
    "ACCOUNT_PENDING",
    "FORBIDDEN",
    "METHOD_DISABLED",
    "PROOF_INVALID",
    "REGISTRATION_CLOSED",
    "SETUP_REQUIRED",
];

/// Reads the annotations of every route file, so that routes behind a setting count too.
#[test]
fn describes_401_and_403_by_their_codes() {
    let routes = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/routes");
    let mut beside_401 = 0;
    for entry in fs::read_dir(routes).expect("route files") {
        let path = entry.expect("route file").path();
        let source = fs::read_to_string(&path).expect("readable");
        for response in source.split("(status = ").skip(1) {
            let (status, rest) = response.split_once(',').unwrap_or((response, ""));
            let described = rest.split("body = ").next().unwrap_or_default();
            if SECOND_FACTOR.iter().any(|code| described.contains(code)) {
                assert_eq!(status, "401", "{}: {described}", path.display());
                beside_401 += 1;
            }
            if status == "403" {
                assert!(
                    FORBIDDEN
                        .iter()
                        .any(|code| described.contains(&format!("`{code}`"))),
                    "{}: a 403 names a code it sends: {described}",
                    path.display()
                );
            }
        }
    }
    assert!(beside_401 > 0, "no route description was read");
}
