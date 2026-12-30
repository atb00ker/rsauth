//! `docs/server-data.md` promises every table of the `auth` schema. A table of a migration that
//! the page does not name fails here.

use std::collections::BTreeSet;
use std::path::Path;

#[test]
fn the_data_page_names_every_table() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let page = std::fs::read_to_string(crate_dir.join("../../docs/server-data.md"))
        .expect("docs/server-data.md");
    let mut tables = BTreeSet::new();
    for entry in std::fs::read_dir(crate_dir.join("migrations")).expect("migrations") {
        let path = entry.expect("a migration").path();
        if !path.to_string_lossy().ends_with(".up.sql") {
            continue;
        }
        let sql = std::fs::read_to_string(&path).expect("a readable migration");
        for statement in sql.split("CREATE TABLE auth.").skip(1) {
            let name: String = statement
                .chars()
                .take_while(|c| c.is_ascii_lowercase() || *c == '_')
                .collect();
            tables.insert(name);
        }
    }
    assert!(tables.contains("users"), "no tables found");
    let missing: Vec<&String> = tables
        .iter()
        .filter(|table| !page.contains(&format!("`{table}`")))
        .collect();
    assert!(
        missing.is_empty(),
        "docs/server-data.md does not name these tables: {missing:?}"
    );
}
